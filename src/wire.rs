use anyhow::{Context, Result, ensure};
use bincode::Options;
use serde::{Serialize, de::DeserializeOwned};

const MAX_ENCODED_PROOF_SIZE: u64 = 16 * 1024 * 1024;

fn options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
        .with_limit(MAX_ENCODED_PROOF_SIZE)
        .reject_trailing_bytes()
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    options().serialize(value).context("encode Flockroot proof")
}

pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = options()
        .deserialize(bytes)
        .context("decode Flockroot proof")?;
    ensure!(
        encode(&value)? == bytes,
        "non-canonical Flockroot proof encoding"
    );
    Ok(value)
}
