use anyhow::{Context, Result};
use clap::ValueEnum;
use clap::{Parser, Subcommand};
use flockroot_shrincs::{
    BatchProof, BatchStatement, BlockAuthorization, BlockStatement, FlockrootBlockProof,
    LigeritoProfile,
    ec_proof::{EcOpeningWitness, prove_ec_openings, verify_ec_openings},
    protocol::{derive_output_key, output_opening, pq_root, tap_tweak},
    prove_batch_with_profile, prove_block_with_profile,
    signer::{keygen_balanced_batch, sign_independent_batch},
    verify_batch_with_profile, verify_block_with_profile,
};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Instant};

#[derive(Parser)]
#[command(name = "flockroot")]
#[command(about = "Flockroot stateful-SHRINCS proof prototype")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProfileArg {
    Fast,
    Slim,
    Secure,
}

impl From<ProfileArg> for LigeritoProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Fast => Self::Fast,
            ProfileArg::Slim => Self::Slim,
            ProfileArg::Secure => Self::Secure,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    Prove {
        #[arg(long)]
        statements: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_enum, default_value = "fast")]
        profile: ProfileArg,
    },
    Verify {
        #[arg(long)]
        statements: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long, value_enum, default_value = "fast")]
        profile: ProfileArg,
    },
    ProveBlock {
        #[arg(long)]
        authorizations: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_enum, default_value = "slim")]
        profile: ProfileArg,
    },
    VerifyBlock {
        #[arg(long)]
        authorizations: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long, value_enum, default_value = "slim")]
        profile: ProfileArg,
    },
    InspectBlock {
        #[arg(long)]
        proof: PathBuf,
    },
    KeygenStatefulBatch {
        #[arg(long)]
        seeds: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 1)]
        depth: u8,
    },
    SignStatefulBatch {
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    BenchFlockSha {
        #[arg(long)]
        compressions: usize,
        #[arg(long, value_enum, default_value = "fast")]
        profile: ProfileArg,
    },
    BenchEcOpenings {
        #[arg(long)]
        count: usize,
    },
}

#[derive(Deserialize)]
struct StatefulSignItem {
    secret_key: String,
    leaf_index: u64,
    message: String,
}

#[derive(Serialize)]
struct GeneratedKeyJson {
    secret_key: String,
    public_key: flockroot_shrincs::ShrincsPublicKey,
}

fn read_statements(path: &PathBuf) -> Result<Vec<BatchStatement>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

fn encoded_size<T: Serialize>(value: &T) -> Result<usize> {
    Ok(flockroot_shrincs::wire::encode(value)?.len())
}

fn main() -> Result<()> {
    let _ = flock_core::init_perf_thread_pool();
    let cli = Cli::parse();
    match cli.command {
        Command::Prove {
            statements,
            output,
            profile,
        } => {
            let statements = read_statements(&statements)?;
            let proof = prove_batch_with_profile(&statements, profile.into())?;
            let encoded = flockroot_shrincs::wire::encode(&proof)?;
            std::fs::write(&output, &encoded)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "proved {} signatures: {} compressions, {} proof bytes",
                statements.len(),
                proof.compression_count,
                encoded.len()
            );
        }
        Command::Verify {
            statements,
            proof,
            profile,
        } => {
            let statements = read_statements(&statements)?;
            let bytes =
                std::fs::read(&proof).with_context(|| format!("read {}", proof.display()))?;
            let proof: BatchProof = flockroot_shrincs::wire::decode(&bytes)?;
            verify_batch_with_profile(&statements, &proof, profile.into())?;
            println!("verified {} signatures", statements.len());
        }
        Command::ProveBlock {
            authorizations,
            output,
            profile,
        } => {
            let bytes = std::fs::read(&authorizations)
                .with_context(|| format!("read {}", authorizations.display()))?;
            let authorizations: Vec<BlockAuthorization> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", authorizations.display()))?;
            let proof = prove_block_with_profile(&authorizations, profile.into())?;
            let encoded = flockroot_shrincs::wire::encode(&proof)?;
            std::fs::write(&output, &encoded)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "proved {} Flockroot spends: {} proof bytes",
                authorizations.len(),
                encoded.len()
            );
        }
        Command::VerifyBlock {
            authorizations,
            proof,
            profile,
        } => {
            let bytes = std::fs::read(&authorizations)
                .with_context(|| format!("read {}", authorizations.display()))?;
            let authorizations: Vec<BlockAuthorization> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", authorizations.display()))?;
            let bytes =
                std::fs::read(&proof).with_context(|| format!("read {}", proof.display()))?;
            let proof: FlockrootBlockProof = flockroot_shrincs::wire::decode(&bytes)?;
            let expected = authorizations
                .iter()
                .map(|authorization| {
                    let tweak = tap_tweak(
                        &authorization.internal_key,
                        &pq_root(&authorization.public_key, &authorization.tap_path),
                    );
                    let opening = output_opening(&authorization.internal_key, &tweak)?;
                    Ok(BlockStatement {
                        output_key: authorization.output_key,
                        message: authorization.message,
                        signed_tweak: opening.signed_tweak,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            verify_block_with_profile(&expected, &proof, profile.into())?;
            println!("verified {} Flockroot spends", expected.len());
        }
        Command::InspectBlock { proof } => {
            let bytes =
                std::fs::read(&proof).with_context(|| format!("read {}", proof.display()))?;
            let proof: FlockrootBlockProof = flockroot_shrincs::wire::decode(&bytes)?;
            let authorizations = proof.authorizations_wire_size();
            let metadata = proof
                .shrincs_proofs
                .iter()
                .map(|proof| proof.metadata_wire_size())
                .sum::<usize>();
            let commitment = proof
                .shrincs_proofs
                .iter()
                .map(|proof| encoded_size(&proof.commitment))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum::<usize>();
            let zerocheck = proof
                .shrincs_proofs
                .iter()
                .map(|proof| {
                    encoded_size(
                        &proof
                            .proof
                            .boolean
                            .as_ref()
                            .expect("boolean proof")
                            .zerocheck,
                    )
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum::<usize>();
            let lincheck = proof
                .shrincs_proofs
                .iter()
                .map(|proof| {
                    encoded_size(
                        &proof
                            .proof
                            .boolean
                            .as_ref()
                            .expect("boolean proof")
                            .lincheck,
                    )
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum::<usize>();
            let wiring = proof
                .shrincs_proofs
                .iter()
                .map(|proof| encoded_size(&proof.proof.wiring))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum::<usize>();
            let pcs_open = proof
                .shrincs_proofs
                .iter()
                .map(|proof| encoded_size(&proof.proof.pcs_open))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum::<usize>();
            let components =
                authorizations + metadata + commitment + zerocheck + lincheck + wiring + pcs_open;

            println!("block_total={}", bytes.len());
            println!("profile={:?}", proof.profile);
            println!("authorizations={authorizations}");
            println!("batches={}", proof.shrincs_proofs.len());
            println!("metadata={metadata}");
            println!("commitment={commitment}");
            println!("zerocheck={zerocheck}");
            println!("lincheck={lincheck}");
            println!("wiring={wiring}");
            println!("pcs_open={pcs_open}");
            println!("framing={}", bytes.len() - components);
            println!(
                "compression_count={}",
                proof
                    .shrincs_proofs
                    .iter()
                    .map(|proof| u64::from(proof.compression_count))
                    .sum::<u64>()
            );
            println!("statements={}", proof.authorizations.len());
            for (index, batch) in proof.shrincs_proofs.iter().enumerate() {
                println!("batch_{index}_statements={}", batch.metadata.len());
                println!("batch_{index}_compressions={}", batch.compression_count);
                println!("batch_{index}_circuit_m={}", batch.commitment.params.m);
                println!("batch_{index}_bytes={}", encoded_size(batch)?);
            }
        }
        Command::KeygenStatefulBatch {
            seeds,
            output,
            depth,
        } => {
            let bytes =
                std::fs::read(&seeds).with_context(|| format!("read {}", seeds.display()))?;
            let encoded_seeds: Vec<String> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", seeds.display()))?;
            let seeds = encoded_seeds
                .iter()
                .map(|seed| {
                    let bytes = hex::decode(seed).context("decode key-generation seed")?;
                    bytes.try_into().map_err(|bytes: Vec<u8>| {
                        anyhow::anyhow!("seed has length {}, expected 48", bytes.len())
                    })
                })
                .collect::<Result<Vec<[u8; 48]>>>()?;
            let started = Instant::now();
            let keys = keygen_balanced_batch(&seeds, depth)?;
            let keys = keys
                .into_iter()
                .map(|key| GeneratedKeyJson {
                    secret_key: hex::encode(key.secret_key),
                    public_key: key.public_key,
                })
                .collect::<Vec<_>>();
            std::fs::write(&output, serde_json::to_vec(&keys)?)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "generated {} independent depth-{} SHRINCS keys in {:.3}s",
                keys.len(),
                depth,
                started.elapsed().as_secs_f64()
            );
        }
        Command::SignStatefulBatch { request, output } => {
            let bytes =
                std::fs::read(&request).with_context(|| format!("read {}", request.display()))?;
            let request: Vec<StatefulSignItem> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", request.display()))?;
            let items = request
                .iter()
                .map(|item| {
                    Ok((
                        hex::decode(&item.secret_key).context("decode SHRINCS secret key")?,
                        item.leaf_index,
                        hex::decode(&item.message).context("decode signing message")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let started = Instant::now();
            let signatures = sign_independent_batch(&items)?;
            let signatures = signatures
                .into_iter()
                .map(|signature| hex::encode(signature.bytes))
                .collect::<Vec<_>>();
            std::fs::write(&output, serde_json::to_vec(&signatures)?)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "signed {} independent stateful SHRINCS messages in {:.3}s",
                signatures.len(),
                started.elapsed().as_secs_f64()
            );
        }
        Command::BenchFlockSha {
            compressions,
            profile,
        } => {
            use flock_core::challenger::FsChallenger;
            use flock_prover::r1cs_hashes::sha2::Sha256HybridSetup;

            anyhow::ensure!(compressions > 0, "compressions must be positive");
            let setup = Sha256HybridSetup::with_profile(compressions, profile.into());
            let inputs = vec![([0u32; 8], [0u32; 16]); compressions];
            let mut prover_challenger = FsChallenger::new(b"flockroot-sha-benchmark-v0");
            let started = Instant::now();
            let (proof, commitment, _, timing) =
                setup.prove_fast_timed(&inputs, &mut prover_challenger);
            let prove_seconds = started.elapsed().as_secs_f64();

            let mut verifier_challenger = FsChallenger::new(b"flockroot-sha-benchmark-v0");
            let started = Instant::now();
            setup
                .verify(&commitment, &proof, &mut verifier_challenger)
                .map_err(|error| anyhow::anyhow!("stock SHA proof failed: {error:?}"))?;
            let verify_seconds = started.elapsed().as_secs_f64();
            let bundle = flock_prover::proof_io::R1csProofBundleLigerito { commitment, proof };

            println!("compressions={compressions}");
            println!("circuit_m={}", setup.m());
            println!("proof_bytes={}", bundle.to_bytes().len());
            println!("prove_seconds={prove_seconds:.6}");
            println!("verify_seconds={verify_seconds:.6}");
            println!(
                "compressions_per_second={:.2}",
                compressions as f64 / prove_seconds
            );
            println!("witness_seconds={:.6}", timing.witness_s);
            println!("commit_seconds={:.6}", timing.commit_s);
            println!("zerocheck_seconds={:.6}", timing.zerocheck_s);
            println!("lincheck_seconds={:.6}", timing.lincheck_s);
            println!("open_seconds={:.6}", timing.open_s);
        }
        Command::BenchEcOpenings { count } => {
            use secp256k1::{PublicKey, Secp256k1, SecretKey};

            anyhow::ensure!(count > 0, "opening count must be positive");
            let secp = Secp256k1::new();
            let mut openings = Vec::with_capacity(count);
            let mut candidate = 1u64;
            for index in 0..count {
                let mut pq_root = [0u8; 32];
                pq_root[24..].copy_from_slice(&(index as u64).to_be_bytes());
                loop {
                    let mut secret_bytes = [0u8; 32];
                    secret_bytes[24..].copy_from_slice(&candidate.to_be_bytes());
                    candidate += 1;
                    let secret = SecretKey::from_byte_array(secret_bytes)?;
                    let internal_key = PublicKey::from_secret_key(&secp, &secret)
                        .x_only_public_key()
                        .0
                        .serialize();
                    let tweak = tap_tweak(&internal_key, &pq_root);
                    if let Ok(output_key) = derive_output_key(&internal_key, &pq_root) {
                        openings.push(EcOpeningWitness {
                            output_key,
                            internal_key,
                            tap_tweak: tweak,
                        });
                        break;
                    }
                }
            }

            let started = Instant::now();
            let proof = prove_ec_openings(&openings)?;
            let prove_seconds = started.elapsed().as_secs_f64();
            let output_keys = openings
                .iter()
                .map(|opening| opening.output_key)
                .collect::<Vec<_>>();
            let started = Instant::now();
            verify_ec_openings(&output_keys, &proof)?;
            let verify_seconds = started.elapsed().as_secs_f64();
            println!("openings={count}");
            println!("proof_bytes={}", encoded_size(&proof)?);
            println!("public_root_bytes=32");
            println!("prove_seconds={prove_seconds:.6}");
            println!("verify_seconds={verify_seconds:.6}");
        }
    }
    Ok(())
}
