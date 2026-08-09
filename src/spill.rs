use anyhow::{Context, Result, ensure};
use flock_core::field::F128;
use flock_core::merkle::Hash;
use flock_core::pcs::ProverData;
use memmap2::{Mmap, MmapOptions};
use std::fs;
use std::io::{Read, Write};
use std::marker::PhantomData;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use tempfile::{Builder, NamedTempFile};

pub struct SpilledProverData {
    codeword: SpilledFile<F128>,
    merkle_tree: SpilledFile<Hash>,
}

pub struct MappedProverData {
    codeword: MappedSlice<F128>,
    merkle_tree: MappedSlice<Hash>,
}

pub struct SpilledWitness {
    words: SpilledFile<F128>,
}

pub struct SpilledF128 {
    values: SpilledFile<F128>,
}

pub struct SpilledBytes {
    values: SpilledFile<u8>,
}

pub struct MappedF128 {
    values: MappedSlice<F128>,
}

pub struct MappedBytes {
    values: MappedSlice<u8>,
}

struct SpilledFile<T> {
    file: NamedTempFile,
    len: usize,
    marker: PhantomData<T>,
}

struct MappedSlice<T> {
    mmap: Mmap,
    len: usize,
    marker: PhantomData<T>,
}

impl SpilledProverData {
    pub fn write(directory: &Path, prover_data: ProverData) -> Result<Self> {
        fs::create_dir_all(directory)
            .with_context(|| format!("create spill directory {}", directory.display()))?;
        let (codeword, merkle_tree) = prover_data.into_parts();
        let codeword_file = SpilledFile::write(directory, "flock-codeword-", &codeword)?;
        drop(codeword);
        let merkle_file = SpilledFile::write(directory, "flock-merkle-", &merkle_tree)?;
        drop(merkle_tree);
        Ok(Self {
            codeword: codeword_file,
            merkle_tree: merkle_file,
        })
    }

    pub fn map(&self) -> Result<MappedProverData> {
        Ok(MappedProverData {
            codeword: self.codeword.map()?,
            merkle_tree: self.merkle_tree.map()?,
        })
    }
}

impl MappedProverData {
    pub fn codeword(&self) -> &[F128] {
        self.codeword.as_slice()
    }

    pub fn merkle_tree(&self) -> &[Hash] {
        self.merkle_tree.as_slice()
    }
}

impl SpilledWitness {
    pub fn write(directory: &Path, witness: &[F128]) -> Result<Self> {
        Ok(Self {
            words: SpilledFile::write(directory, "flock-witness-", witness)?,
        })
    }

    pub fn load(&self) -> Result<Vec<F128>> {
        self.words.load()
    }

    pub fn map(&self) -> Result<MappedF128> {
        Ok(MappedF128 {
            values: self.words.map()?,
        })
    }
}

impl SpilledF128 {
    pub fn write(directory: &Path, prefix: &str, values: &[F128]) -> Result<Self> {
        Ok(Self {
            values: SpilledFile::write(directory, prefix, values)?,
        })
    }

    pub fn map(&self) -> Result<MappedF128> {
        Ok(MappedF128 {
            values: self.values.map()?,
        })
    }
}

impl SpilledBytes {
    pub fn write(directory: &Path, prefix: &str, values: &[u8]) -> Result<Self> {
        Ok(Self {
            values: SpilledFile::write(directory, prefix, values)?,
        })
    }

    pub fn map(&self) -> Result<MappedBytes> {
        Ok(MappedBytes {
            values: self.values.map()?,
        })
    }
}

impl MappedF128 {
    pub fn as_slice(&self) -> &[F128] {
        self.values.as_slice()
    }
}

impl MappedBytes {
    pub fn as_slice(&self) -> &[u8] {
        self.values.as_slice()
    }
}

impl<T: Copy> SpilledFile<T> {
    fn write(directory: &Path, prefix: &str, values: &[T]) -> Result<Self> {
        let mut file = Builder::new()
            .prefix(prefix)
            .tempfile_in(directory)
            .with_context(|| format!("create spill file in {}", directory.display()))?;
        file.write_all(as_bytes(values))
            .context("write spill file")?;
        file.flush().context("flush spill file")?;
        file.as_file()
            .sync_data()
            .context("sync spill file before dropping cached pages")?;
        #[cfg(target_os = "linux")]
        {
            let rc = unsafe {
                libc::posix_fadvise(file.as_file().as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED)
            };
            ensure!(rc == 0, "posix_fadvise(DONTNEED) failed: {rc}");
        }
        Ok(Self {
            file,
            len: values.len(),
            marker: PhantomData,
        })
    }

    fn map(&self) -> Result<MappedSlice<T>> {
        let mmap =
            unsafe { MmapOptions::new().map(self.file.as_file()) }.context("map spill file")?;
        #[cfg(unix)]
        mmap.advise(memmap2::Advice::Sequential)
            .context("mark spill mapping sequential")?;
        ensure!(
            mmap.len() == self.len * size_of::<T>(),
            "wrong spill file length"
        );
        Ok(MappedSlice {
            mmap,
            len: self.len,
            marker: PhantomData,
        })
    }

    fn load(&self) -> Result<Vec<T>> {
        let mut file = self.file.reopen().context("reopen spill file")?;
        let mut values = Vec::with_capacity(self.len);
        unsafe {
            values.set_len(self.len);
        }
        file.read_exact(as_bytes_mut(&mut values))
            .context("read spill file")?;
        Ok(values)
    }
}

impl<T> MappedSlice<T> {
    fn as_slice(&self) -> &[T] {
        assert_eq!(self.mmap.as_ptr().align_offset(align_of::<T>()), 0);
        unsafe { std::slice::from_raw_parts(self.mmap.as_ptr().cast(), self.len) }
    }
}

fn as_bytes<T>(values: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(values.as_ptr().cast(), std::mem::size_of_val(values)) }
}

fn as_bytes_mut<T>(values: &mut [T]) -> &mut [u8] {
    unsafe {
        std::slice::from_raw_parts_mut(values.as_mut_ptr().cast(), std::mem::size_of_val(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_map_and_load_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let values = (0..257)
            .map(|index| F128 {
                lo: index,
                hi: !index,
            })
            .collect::<Vec<_>>();
        let spilled = SpilledWitness::write(directory.path(), &values).unwrap();

        assert_eq!(spilled.map().unwrap().as_slice(), values);
        assert_eq!(spilled.load().unwrap(), values);
    }
}
