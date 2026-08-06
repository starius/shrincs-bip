use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use flockroot_shrincs::{
    BatchProof, BatchStatement, BlockAuthorization, FlockrootBlockProof, prove_batch, prove_block,
    verify_batch, verify_block,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "flockroot")]
#[command(about = "Flockroot stateful-SHRINCS proof prototype")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Prove {
        #[arg(long)]
        statements: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        #[arg(long)]
        statements: PathBuf,
        #[arg(long)]
        proof: PathBuf,
    },
    ProveBlock {
        #[arg(long)]
        authorizations: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    VerifyBlock {
        #[arg(long)]
        proof: PathBuf,
    },
}

fn read_statements(path: &PathBuf) -> Result<Vec<BatchStatement>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Prove { statements, output } => {
            let statements = read_statements(&statements)?;
            let proof = prove_batch(&statements)?;
            let encoded = bincode::serialize(&proof)?;
            std::fs::write(&output, &encoded)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "proved {} signatures: {} compressions, {} proof bytes",
                statements.len(),
                proof.compression_count,
                encoded.len()
            );
        }
        Command::Verify { statements, proof } => {
            let statements = read_statements(&statements)?;
            let bytes =
                std::fs::read(&proof).with_context(|| format!("read {}", proof.display()))?;
            let proof: BatchProof = bincode::deserialize(&bytes)?;
            verify_batch(&statements, &proof)?;
            println!("verified {} signatures", statements.len());
        }
        Command::ProveBlock {
            authorizations,
            output,
        } => {
            let bytes = std::fs::read(&authorizations)
                .with_context(|| format!("read {}", authorizations.display()))?;
            let authorizations: Vec<BlockAuthorization> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", authorizations.display()))?;
            let proof = prove_block(&authorizations)?;
            let encoded = bincode::serialize(&proof)?;
            std::fs::write(&output, &encoded)
                .with_context(|| format!("write {}", output.display()))?;
            println!(
                "proved {} Flockroot spends: {} proof bytes",
                authorizations.len(),
                encoded.len()
            );
        }
        Command::VerifyBlock { proof } => {
            let bytes =
                std::fs::read(&proof).with_context(|| format!("read {}", proof.display()))?;
            let proof: FlockrootBlockProof = bincode::deserialize(&bytes)?;
            let expected = proof
                .authorizations
                .iter()
                .map(|authorization| (authorization.output_key, authorization.message))
                .collect::<Vec<_>>();
            verify_block(&expected, &proof)?;
            println!("verified {} Flockroot spends", expected.len());
        }
    }
    Ok(())
}
