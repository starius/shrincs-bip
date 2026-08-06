use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use flockroot_shrincs::{BatchProof, BatchStatement, prove_batch, verify_batch};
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
    }
    Ok(())
}
