use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, ValueEnum};
use flockroot_shrincs::{
    BlockAuthorization, LigeritoProfile, ShrincsPublicKey,
    protocol::{pq_leaf, taproot_tree_root},
    prove_block_with_profile,
    signer::{keygen_balanced_batch, sign_independent_batch},
};
use num_bigint::BigUint;
use secp256k1::{Keypair, Parity, Scalar, Secp256k1, SecretKey};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const PROOF_MAGIC: &[u8] = b"FLOCKRT\0";
const PROOF_VERSION: u8 = 1;
const TARGET_BLOCK_WEIGHT: usize = 3_950_000;
const MAX_BLOCK_WEIGHT: usize = 4_000_000;
const MAX_FUNDING_OUTPUTS: usize = 2_000;
const NORMAL_TAPROOT_SPENDS_PER_MODE: usize = 8;
const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;
const REGTEST_SUBSIDY: u64 = 5_000_000_000;
const REGTEST_BITS: u32 = 0x207f_ffff;
const TAPLEAF_VERSION: u8 = 0xc0;

#[derive(Parser)]
#[command(about = "Rust end-to-end regtest for the Flockroot prototype")]
struct Args {
    #[arg(long)]
    bitcoind: PathBuf,
    #[arg(long)]
    bitcoin_cli: PathBuf,
    #[arg(long)]
    work_dir: PathBuf,
    #[arg(long, default_value_t = 9_500)]
    spends: usize,
    #[arg(long, default_value_t = 22)]
    threads: usize,
    #[arg(long, value_enum, default_value = "slim")]
    profile: ProfileArg,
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

struct Node {
    cli: PathBuf,
    datadir: PathBuf,
    stopped: bool,
}

impl Node {
    fn start(
        bitcoind: &Path,
        cli: &Path,
        datadir: PathBuf,
        rpc_port: u16,
        port: u16,
    ) -> Result<Self> {
        fs::create_dir_all(&datadir)?;
        fs::write(
            datadir.join("bitcoin.conf"),
            format!(
                "regtest=1\nserver=1\nlisten=0\ndiscover=0\ndnsseed=0\nfixedseeds=0\n\
                 acceptnonstdtxn=1\n[regtest]\nrpcport={rpc_port}\nport={port}\n"
            ),
        )?;
        let status = Command::new(bitcoind)
            .arg(format!("-datadir={}", datadir.display()))
            .arg("-daemonwait")
            .status()
            .with_context(|| format!("start {}", bitcoind.display()))?;
        ensure!(status.success(), "bitcoind failed to start");
        Ok(Self {
            cli: cli.to_path_buf(),
            datadir,
            stopped: false,
        })
    }

    fn rpc(&self, method: &str, args: &[&str]) -> Result<String> {
        let output = Command::new(&self.cli)
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg("-regtest")
            .arg("-rpcwait")
            .arg(method)
            .args(args)
            .output()
            .with_context(|| format!("run bitcoin-cli {method}"))?;
        ensure!(
            output.status.success(),
            "bitcoin-cli {method} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn submit_block(&self, block: &[u8]) -> Result<String> {
        let mut child = Command::new(&self.cli)
            .arg(format!("-datadir={}", self.datadir.display()))
            .arg("-regtest")
            .arg("-rpcwait")
            .arg("-stdin")
            .arg("submitblock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("start bitcoin-cli submitblock")?;
        writeln!(child.stdin.take().unwrap(), "{}", hex::encode(block))?;
        let output = child.wait_with_output()?;
        ensure!(
            output.status.success(),
            "submitblock RPC failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn stop(&mut self) {
        if !self.stopped {
            let _ = self.rpc("stop", &[]);
            self.stopped = true;
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Debug, Serialize)]
struct OutPoint {
    #[serde(serialize_with = "serialize_hash")]
    txid: [u8; 32],
    vout: u32,
}

#[derive(Clone, Debug)]
struct TxIn {
    previous_output: OutPoint,
    script_sig: Vec<u8>,
    sequence: u32,
    witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize)]
struct TxOut {
    value: u64,
    #[serde(serialize_with = "serialize_bytes")]
    script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Transaction {
    version: i32,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
}

impl Transaction {
    fn serialize(&self, with_witness: bool) -> Vec<u8> {
        let has_witness = with_witness && self.inputs.iter().any(|input| !input.witness.is_empty());
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        if has_witness {
            out.extend_from_slice(&[0, 1]);
        }
        write_compact_size(&mut out, self.inputs.len());
        for input in &self.inputs {
            out.extend_from_slice(&input.previous_output.txid);
            out.extend_from_slice(&input.previous_output.vout.to_le_bytes());
            write_bytes(&mut out, &input.script_sig);
            out.extend_from_slice(&input.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len());
        for output in &self.outputs {
            out.extend_from_slice(&output.value.to_le_bytes());
            write_bytes(&mut out, &output.script_pubkey);
        }
        if has_witness {
            for input in &self.inputs {
                write_compact_size(&mut out, input.witness.len());
                for element in &input.witness {
                    write_bytes(&mut out, element);
                }
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    fn txid(&self) -> [u8; 32] {
        sha256d(&self.serialize(false))
    }

    fn wtxid(&self) -> [u8; 32] {
        sha256d(&self.serialize(true))
    }

    fn weight(&self) -> usize {
        let base = self.serialize(false).len();
        base * 3 + self.serialize(true).len()
    }
}

#[derive(Clone)]
struct Block {
    header: [u8; 80],
    transactions: Vec<Transaction>,
}

impl Block {
    fn serialize(&self) -> Vec<u8> {
        let mut out = self.header.to_vec();
        write_compact_size(&mut out, self.transactions.len());
        for tx in &self.transactions {
            out.extend_from_slice(&tx.serialize(true));
        }
        out
    }

    fn weight(&self) -> usize {
        let total = self.serialize().len();
        let stripped = 80
            + compact_size_len(self.transactions.len())
            + self
                .transactions
                .iter()
                .map(|tx| tx.serialize(false).len())
                .sum::<usize>();
        stripped * 3 + total
    }

    fn hash(&self) -> [u8; 32] {
        sha256d(&self.header)
    }
}

#[derive(Clone)]
struct DerivedKey {
    internal_secret: [u8; 32],
    internal_key: [u8; 32],
    output_secret: [u8; 32],
    output_key: [u8; 32],
    tap_tweak: [u8; 32],
    signed_tweak: [u8; 32],
    output_odd: bool,
}

#[derive(Clone)]
struct FlockKey {
    ec: DerivedKey,
    shrincs_secret: Vec<u8>,
    shrincs_public: ShrincsPublicKey,
    tap_path: Vec<[u8; 32]>,
    script_pubkey: Vec<u8>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        args.spends > 0 && args.spends <= 16_384,
        "invalid spend count"
    );
    ensure!(args.threads > 0, "thread count must be positive");
    unsafe { std::env::set_var("RAYON_NUM_THREADS", args.threads.to_string()) };

    if args.work_dir.exists() {
        fs::remove_dir_all(&args.work_dir)?;
    }
    fs::create_dir_all(&args.work_dir)?;
    let artifacts = args.work_dir.join("artifacts");
    fs::create_dir_all(&artifacts)?;

    let mut node0 = Node::start(
        &args.bitcoind,
        &args.bitcoin_cli,
        args.work_dir.join("node0"),
        19443,
        19445,
    )?;
    let mut node1 = Node::start(
        &args.bitcoind,
        &args.bitcoin_cli,
        args.work_dir.join("node1"),
        19444,
        19446,
    )?;

    let genesis = node0.rpc("getbestblockhash", &[])?;
    ensure!(
        genesis == node1.rpc("getbestblockhash", &[])?,
        "genesis mismatch"
    );
    let mut previous = decode_display_hash(&genesis)?;
    let mut block_time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32;
    let mut mature_coinbases = Vec::new();
    let chain_started = Instant::now();
    for height in 1..=106u32 {
        let block = make_block(previous, height, block_time, Vec::new(), Vec::new())?;
        submit_valid(&node0, &block)?;
        submit_valid(&node1, &block)?;
        previous = block.hash();
        block_time += 1;
        if height <= 5 {
            mature_coinbases.push(OutPoint {
                txid: block.transactions[0].txid(),
                vout: 0,
            });
        }
    }
    let maturity_chain_seconds = chain_started.elapsed().as_secs_f64();

    let keygen_started = Instant::now();
    let seeds = (0..=args.spends)
        .map(|index| {
            let mut hasher = Sha512::new();
            hasher.update(b"Flockroot independent SHRINCS key");
            hasher.update((index as u64).to_be_bytes());
            hasher.finalize()[..48].try_into().unwrap()
        })
        .collect::<Vec<[u8; 48]>>();
    let generated = keygen_balanced_batch(&seeds, 1)?;
    let shrincs_keygen_seconds = keygen_started.elapsed().as_secs_f64();

    let secp = Secp256k1::new();
    let ec_started = Instant::now();
    let mut flock_keys = Vec::with_capacity(args.spends);
    for (index, key) in generated.iter().take(args.spends).enumerate() {
        let tap_path = (0..index % 5)
            .map(|level| {
                let mut input = (index as u32).to_be_bytes().to_vec();
                input.push(level as u8);
                tagged_hash("Flockroot/TestSibling", &input)
            })
            .collect::<Vec<_>>();
        let (root, _) = taproot_tree_root(&pq_leaf(&key.public_key), &tap_path);
        let ec = derive_key(&secp, (index as u64) + 1, Some(root))?;
        flock_keys.push(FlockKey {
            script_pubkey: witness_program(2, &ec.output_key),
            ec,
            shrincs_secret: key.secret_key.clone(),
            shrincs_public: key.public_key.clone(),
            tap_path,
        });
    }

    let leaf_script = vec![0x51];
    let script_root = tapleaf_hash(&leaf_script);
    let other_leaf = tapleaf_hash(&[0x6a]);
    let script_shrincs = &generated[args.spends];
    let pq_node = tapbranch_hash(pq_leaf(&script_shrincs.public_key), other_leaf);
    let script_path = vec![other_leaf, script_root];
    let (flock_script_root, _) =
        taproot_tree_root(&pq_leaf(&script_shrincs.public_key), &script_path);
    let script_ec = derive_key(&secp, (args.spends as u64) + 1, Some(flock_script_root))?;
    let flock_script_pubkey = witness_program(2, &script_ec.output_key);

    let normal_key_ec = derive_key(&secp, (args.spends as u64) + 2, None)?;
    let normal_key_script = witness_program(1, &normal_key_ec.output_key);
    let normal_script_leaf = tapleaf_hash(&leaf_script);
    let normal_script_ec = derive_key(&secp, (args.spends as u64) + 3, Some(normal_script_leaf))?;
    let normal_script_pubkey = witness_program(1, &normal_script_ec.output_key);
    let ec_setup_seconds = ec_started.elapsed().as_secs_f64();

    let mut funding_scripts = flock_keys
        .iter()
        .map(|key| key.script_pubkey.clone())
        .collect::<Vec<_>>();
    funding_scripts.push(flock_script_pubkey.clone());
    funding_scripts.extend(std::iter::repeat_n(
        normal_key_script.clone(),
        NORMAL_TAPROOT_SPENDS_PER_MODE,
    ));
    funding_scripts.extend(std::iter::repeat_n(
        normal_script_pubkey.clone(),
        NORMAL_TAPROOT_SPENDS_PER_MODE,
    ));
    let funding_started = Instant::now();
    let mut funding_transactions = Vec::new();
    let mut funding_outpoints = Vec::with_capacity(funding_scripts.len());
    let mut funding_outputs = Vec::with_capacity(funding_scripts.len());
    for (chunk, source) in funding_scripts
        .chunks(MAX_FUNDING_OUTPUTS)
        .zip(mature_coinbases.iter())
    {
        let outputs = chunk
            .iter()
            .map(|script| TxOut {
                value: FUNDING_VALUE,
                script_pubkey: script.clone(),
            })
            .collect::<Vec<_>>();
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: source.clone(),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: Vec::new(),
            }],
            outputs,
            lock_time: 0,
        };
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            funding_outpoints.push(OutPoint {
                txid,
                vout: vout as u32,
            });
            funding_outputs.push(output.clone());
        }
        funding_transactions.push(tx);
    }
    ensure!(
        funding_outpoints.len() == funding_scripts.len(),
        "funding output count mismatch"
    );
    let funding_block = make_block(
        previous,
        107,
        block_time,
        funding_transactions.clone(),
        Vec::new(),
    )?;
    submit_valid(&node0, &funding_block)?;
    submit_valid(&node1, &funding_block)?;
    previous = funding_block.hash();
    block_time += 1;
    let funding_seconds = funding_started.elapsed().as_secs_f64();

    let spends_started = Instant::now();
    let mut transactions = Vec::new();
    let mut messages = Vec::with_capacity(args.spends);
    for index in 0..args.spends {
        let mut tx = spend_transaction(&funding_outpoints[index], &funding_outputs[index]);
        let sighash = taproot_sighash(&tx, &funding_outputs[index]);
        let signature = sign_schnorr(&secp, &flock_keys[index].ec.output_secret, &sighash)?;
        let mut payload = signature.to_vec();
        payload.extend_from_slice(&flock_keys[index].ec.signed_tweak);
        tx.inputs[0].witness = vec![payload];
        transactions.push(tx);
        messages.push(sighash);
    }
    let signing_items = flock_keys
        .iter()
        .zip(&messages)
        .map(|(key, message)| (key.shrincs_secret.clone(), 0, message.to_vec()))
        .collect::<Vec<_>>();
    let shrincs_sign_started = Instant::now();
    let shrincs_signatures = sign_independent_batch(&signing_items)?;
    let shrincs_sign_seconds = shrincs_sign_started.elapsed().as_secs_f64();
    let authorizations = flock_keys
        .iter()
        .zip(messages.iter().zip(shrincs_signatures))
        .map(|(key, (message, signature))| BlockAuthorization {
            output_key: key.ec.output_key,
            internal_key: key.ec.internal_key,
            public_key: key.shrincs_public.clone(),
            tap_path: key.tap_path.clone(),
            message: *message,
            signature,
        })
        .collect::<Vec<_>>();

    let script_index = args.spends;
    let mut script_tx = spend_transaction(
        &funding_outpoints[script_index],
        &funding_outputs[script_index],
    );
    script_tx.inputs[0].witness = vec![
        leaf_script.clone(),
        [
            vec![TAPLEAF_VERSION | u8::from(script_ec.output_odd)],
            script_ec.internal_key.to_vec(),
            pq_node.to_vec(),
        ]
        .concat(),
    ];
    transactions.push(script_tx);

    let normal_key_start = args.spends + 1;
    let normal_script_start = normal_key_start + NORMAL_TAPROOT_SPENDS_PER_MODE;
    for index in normal_key_start..normal_script_start {
        let mut tx = spend_transaction(&funding_outpoints[index], &funding_outputs[index]);
        let sighash = taproot_sighash(&tx, &funding_outputs[index]);
        tx.inputs[0].witness =
            vec![sign_schnorr(&secp, &normal_key_ec.output_secret, &sighash)?.to_vec()];
        transactions.push(tx);
    }
    for index in normal_script_start..normal_script_start + NORMAL_TAPROOT_SPENDS_PER_MODE {
        let mut tx = spend_transaction(&funding_outpoints[index], &funding_outputs[index]);
        tx.inputs[0].witness = vec![
            leaf_script.clone(),
            [
                vec![TAPLEAF_VERSION | u8::from(normal_script_ec.output_odd)],
                normal_script_ec.internal_key.to_vec(),
            ]
            .concat(),
        ];
        transactions.push(tx);
    }
    let spend_setup_seconds = spends_started.elapsed().as_secs_f64();

    fs::write(
        artifacts.join("authorizations.json"),
        serde_json::to_vec_pretty(&authorizations)?,
    )?;
    let prove_started = Instant::now();
    let proof = prove_block_with_profile(&authorizations, args.profile.into())?;
    let proof_bytes = flockroot_shrincs::wire::encode(&proof)?;
    let prove_seconds = prove_started.elapsed().as_secs_f64();
    fs::write(artifacts.join("flockroot-proof.bin"), &proof_bytes)?;
    let mut carrier = PROOF_MAGIC.to_vec();
    carrier.push(PROOF_VERSION);
    carrier.extend_from_slice(&proof_bytes);

    let transactions_without_proof = transactions.clone();
    transactions[0].inputs[0].witness.push(carrier.clone());

    let missing_block = make_block(
        previous,
        108,
        block_time,
        transactions_without_proof.clone(),
        Vec::new(),
    )?;
    expect_rejection(&node0, &missing_block, "bad-flockroot-proof")?;

    let mut tampered_transactions = transactions.clone();
    let proof_element = &mut tampered_transactions[0].inputs[0].witness[1];
    let middle = proof_element.len() / 2;
    proof_element[middle] ^= 1;
    let tampered_block = make_block(previous, 108, block_time, tampered_transactions, Vec::new())?;
    expect_rejection(&node0, &tampered_block, "bad-flockroot-proof")?;

    if args.spends > 1 {
        let mut duplicate_transactions = transactions.clone();
        duplicate_transactions[1].inputs[0]
            .witness
            .push(carrier.clone());
        let duplicate_block = make_block(
            previous,
            108,
            block_time,
            duplicate_transactions,
            Vec::new(),
        )?;
        if duplicate_block.weight() <= MAX_BLOCK_WEIGHT {
            expect_rejection(&node0, &duplicate_block, "bad-flockroot-spend")?;
        }
    }

    for offset in [0usize, 64] {
        let mut changed_transactions = transactions.clone();
        changed_transactions[0].inputs[0].witness[0][offset] ^= 1;
        let changed_block =
            make_block(previous, 108, block_time, changed_transactions, Vec::new())?;
        expect_rejection(&node0, &changed_block, "bad-flockroot-proof")?;
    }

    let workload_block = make_block(previous, 108, block_time, transactions.clone(), Vec::new())?;
    ensure!(
        workload_block.weight() <= MAX_BLOCK_WEIGHT,
        "workload block has weight {}",
        workload_block.weight()
    );
    let mut filler_outputs = Vec::new();
    loop {
        let index = filler_outputs.len() as u32;
        let mut script = vec![0x6a, 0x4d];
        let mut payload = b"FILL".to_vec();
        payload.extend_from_slice(&index.to_le_bytes());
        payload.resize(8_000, 0);
        script.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        script.extend_from_slice(&payload);
        let mut candidate = filler_outputs.clone();
        candidate.push(TxOut {
            value: 0,
            script_pubkey: script,
        });
        let block = make_block(
            previous,
            108,
            block_time,
            transactions.clone(),
            candidate.clone(),
        )?;
        if block.weight() > MAX_BLOCK_WEIGHT {
            break;
        }
        filler_outputs = candidate;
        if block.weight() >= TARGET_BLOCK_WEIGHT {
            break;
        }
    }
    let block = make_block(
        previous,
        108,
        block_time,
        transactions.clone(),
        filler_outputs,
    )?;
    ensure!(block.weight() <= MAX_BLOCK_WEIGHT, "final block overweight");
    let validate0_started = Instant::now();
    submit_valid(&node0, &block)?;
    let validation_node0_seconds = validate0_started.elapsed().as_secs_f64();
    let validate1_started = Instant::now();
    submit_valid(&node1, &block)?;
    let validation_node1_seconds = validate1_started.elapsed().as_secs_f64();

    fs::write(artifacts.join("block.hex"), hex::encode(block.serialize()))?;
    fs::write(
        artifacts.join("funding-transactions.json"),
        serde_json::to_vec_pretty(
            &funding_transactions
                .iter()
                .map(|tx| hex::encode(tx.serialize(true)))
                .collect::<Vec<_>>(),
        )?,
    )?;
    fs::write(
        artifacts.join("spending-transactions.json"),
        serde_json::to_vec_pretty(
            &transactions
                .iter()
                .map(|tx| hex::encode(tx.serialize(true)))
                .collect::<Vec<_>>(),
        )?,
    )?;
    fs::write(
        artifacts.join("keys.json"),
        serde_json::to_vec_pretty(
            &flock_keys
                .iter()
                .map(|key| {
                    json!({
                        "ec_internal_secret": hex::encode(key.ec.internal_secret),
                        "ec_internal_key": hex::encode(key.ec.internal_key),
                        "ec_output_secret": hex::encode(key.ec.output_secret),
                        "ec_output_key": hex::encode(key.ec.output_key),
                        "tap_tweak": hex::encode(key.ec.tap_tweak),
                        "signed_tweak": hex::encode(key.ec.signed_tweak),
                        "shrincs_secret": hex::encode(&key.shrincs_secret),
                        "shrincs_public": hex::encode(key.shrincs_public.to_bytes()),
                        "script_pubkey": hex::encode(&key.script_pubkey),
                    })
                })
                .collect::<Vec<_>>(),
        )?,
    )?;

    let metrics = json!({
        "name": "Flockroot explicit tweaks, Rust regtest",
        "flock_profile": format!("{:?}", args.profile).to_lowercase(),
        "key_path_spends": args.spends,
        "independent_shrincs_keys": args.spends + 1,
        "shrincs_key_depth": 1,
        "key_spend_payload_bytes_each": 96,
        "explicit_key_transactions_weight": transactions_without_proof[..args.spends].iter().map(Transaction::weight).sum::<usize>(),
        "proof_bytes": proof_bytes.len(),
        "proof_carrier_bytes": carrier.len(),
        "compression_count": proof.shrincs_proofs.iter().map(|proof| u64::from(proof.compression_count)).sum::<u64>(),
        "circuit_m": proof.shrincs_proofs.iter().map(|proof| proof.commitment.params.m).collect::<Vec<_>>(),
        "proof_batches": proof.shrincs_proofs.len(),
        "maturity_chain_seconds": maturity_chain_seconds,
        "shrincs_keygen_seconds": shrincs_keygen_seconds,
        "ec_setup_seconds": ec_setup_seconds,
        "funding_seconds": funding_seconds,
        "shrincs_sign_seconds": shrincs_sign_seconds,
        "spend_setup_seconds": spend_setup_seconds,
        "prove_seconds": prove_seconds,
        "validation_node0_seconds": validation_node0_seconds,
        "validation_node1_seconds": validation_node1_seconds,
        "workload_block_bytes": workload_block.serialize().len(),
        "workload_block_weight": workload_block.weight(),
        "block_bytes": block.serialize().len(),
        "block_weight": block.weight(),
        "filler_weight": block.weight() - workload_block.weight(),
        "block_hash": display_hash(&block.hash()),
        "funding_txids": funding_transactions.iter().map(|tx| display_hash(&tx.txid())).collect::<Vec<_>>(),
        "first_script_pubkey": hex::encode(&flock_keys[0].script_pubkey),
    });
    fs::write(
        artifacts.join("metrics.json"),
        serde_json::to_vec_pretty(&metrics)?,
    )?;
    println!("{}", serde_json::to_string_pretty(&metrics)?);

    node0.stop();
    node1.stop();
    Ok(())
}

fn spend_transaction(outpoint: &OutPoint, prevout: &TxOut) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 0,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: prevout.value - SPEND_FEE,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    }
}

fn taproot_sighash(tx: &Transaction, prevout: &TxOut) -> [u8; 32] {
    debug_assert_eq!(tx.inputs.len(), 1);
    let mut prevouts = Vec::new();
    prevouts.extend_from_slice(&tx.inputs[0].previous_output.txid);
    prevouts.extend_from_slice(&tx.inputs[0].previous_output.vout.to_le_bytes());
    let amounts = prevout.value.to_le_bytes();
    let mut scripts = Vec::new();
    write_bytes(&mut scripts, &prevout.script_pubkey);
    let sequences = tx.inputs[0].sequence.to_le_bytes();
    let mut outputs = Vec::new();
    for output in &tx.outputs {
        outputs.extend_from_slice(&output.value.to_le_bytes());
        write_bytes(&mut outputs, &output.script_pubkey);
    }

    let mut message = Vec::new();
    message.push(0); // epoch
    message.push(0); // SIGHASH_DEFAULT
    message.extend_from_slice(&tx.version.to_le_bytes());
    message.extend_from_slice(&tx.lock_time.to_le_bytes());
    message.extend_from_slice(&Sha256::digest(prevouts));
    message.extend_from_slice(&Sha256::digest(amounts));
    message.extend_from_slice(&Sha256::digest(scripts));
    message.extend_from_slice(&Sha256::digest(sequences));
    message.extend_from_slice(&Sha256::digest(outputs));
    message.push(0); // ext_flag = 0, no annex
    message.extend_from_slice(&0u32.to_le_bytes());
    tagged_hash("TapSighash", &message)
}

fn derive_key(
    secp: &Secp256k1<secp256k1::All>,
    secret_value: u64,
    merkle_root: Option<[u8; 32]>,
) -> Result<DerivedKey> {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&secret_value.to_be_bytes());
    let secret = SecretKey::from_byte_array(bytes)?;
    let keypair = Keypair::from_secret_key(secp, &secret);
    let (internal, internal_parity) = keypair.x_only_public_key();
    let internal_key = internal.serialize();
    let normalized = if internal_parity == Parity::Odd {
        secret.negate()
    } else {
        secret
    };
    let mut tweak_input = internal_key.to_vec();
    if let Some(root) = merkle_root {
        tweak_input.extend_from_slice(&root);
    }
    let tap_tweak = tagged_hash("TapTweak", &tweak_input);
    let scalar =
        Scalar::from_be_bytes(tap_tweak).map_err(|_| anyhow::anyhow!("invalid TapTweak"))?;
    let output_secret_key = normalized.add_tweak(&scalar)?;
    let output_keypair = Keypair::from_secret_key(secp, &output_secret_key);
    let (output, output_parity) = output_keypair.x_only_public_key();
    let output_odd = output_parity == Parity::Odd;
    let signed_tweak = if output_odd {
        negate_scalar(tap_tweak)
    } else {
        tap_tweak
    };
    Ok(DerivedKey {
        internal_secret: bytes,
        internal_key,
        output_secret: output_secret_key.secret_bytes(),
        output_key: output.serialize(),
        tap_tweak,
        signed_tweak,
        output_odd,
    })
}

fn sign_schnorr(
    secp: &Secp256k1<secp256k1::All>,
    secret: &[u8; 32],
    digest: &[u8; 32],
) -> Result<[u8; 64]> {
    let secret = SecretKey::from_byte_array(*secret)?;
    let keypair = Keypair::from_secret_key(secp, &secret);
    Ok(secp
        .sign_schnorr_no_aux_rand(digest, &keypair)
        .to_byte_array())
}

fn make_block(
    previous: [u8; 32],
    height: u32,
    time: u32,
    transactions: Vec<Transaction>,
    extra_coinbase_outputs: Vec<TxOut>,
) -> Result<Block> {
    let has_witness = transactions
        .iter()
        .any(|transaction| transaction.serialize(true) != transaction.serialize(false));
    let mut coinbase_outputs = vec![TxOut {
        value: REGTEST_SUBSIDY,
        script_pubkey: vec![0x51],
    }];
    coinbase_outputs.extend(extra_coinbase_outputs);
    let mut coinbase = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0u8; 32],
                vout: u32::MAX,
            },
            script_sig: coinbase_height_script(height),
            sequence: u32::MAX,
            witness: if has_witness {
                vec![vec![0u8; 32]]
            } else {
                Vec::new()
            },
        }],
        outputs: coinbase_outputs,
        lock_time: 0,
    };
    if has_witness {
        let mut wtxids = vec![[0u8; 32]];
        wtxids.extend(transactions.iter().map(Transaction::wtxid));
        let witness_root = merkle_root(wtxids);
        let mut commitment_input = witness_root.to_vec();
        commitment_input.extend_from_slice(&[0u8; 32]);
        let commitment = sha256d(&commitment_input);
        coinbase.outputs.push(TxOut {
            value: 0,
            script_pubkey: [
                vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed],
                commitment.to_vec(),
            ]
            .concat(),
        });
    }
    let mut all_transactions = vec![coinbase];
    all_transactions.extend(transactions);
    let tx_root = merkle_root(all_transactions.iter().map(Transaction::txid).collect());
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    header[4..36].copy_from_slice(&previous);
    header[36..68].copy_from_slice(&tx_root);
    header[68..72].copy_from_slice(&time.to_le_bytes());
    header[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
    solve_header(&mut header)?;
    Ok(Block {
        header,
        transactions: all_transactions,
    })
}

fn submit_valid(node: &Node, block: &Block) -> Result<()> {
    let result = node.submit_block(&block.serialize())?;
    ensure!(
        result.is_empty() || result == "null",
        "block rejected: {result}"
    );
    Ok(())
}

fn expect_rejection(node: &Node, block: &Block, expected: &str) -> Result<()> {
    let result = node.submit_block(&block.serialize())?;
    ensure!(
        result.contains(expected),
        "expected {expected}, submitblock returned {result:?}"
    );
    Ok(())
}

fn solve_header(header: &mut [u8; 80]) -> Result<()> {
    let exponent = (REGTEST_BITS >> 24) as usize;
    let mantissa = REGTEST_BITS & 0x007f_ffff;
    let target = BigUint::from(mantissa) << (8 * (exponent - 3));
    for nonce in 0..=u32::MAX {
        header[76..80].copy_from_slice(&nonce.to_le_bytes());
        if BigUint::from_bytes_le(&sha256d(header)) <= target {
            return Ok(());
        }
    }
    bail!("failed to solve regtest block")
}

fn merkle_root(mut hashes: Vec<[u8; 32]>) -> [u8; 32] {
    assert!(!hashes.is_empty());
    while hashes.len() > 1 {
        if hashes.len() % 2 == 1 {
            hashes.push(*hashes.last().unwrap());
        }
        hashes = hashes
            .chunks_exact(2)
            .map(|pair| sha256d(&[pair[0].as_slice(), pair[1].as_slice()].concat()))
            .collect();
    }
    hashes[0]
}

fn tapleaf_hash(script: &[u8]) -> [u8; 32] {
    let mut input = vec![TAPLEAF_VERSION];
    write_bytes(&mut input, script);
    tagged_hash("TapLeaf", &input)
}

fn tapbranch_hash(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let (left, right) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    tagged_hash("TapBranch", &[left.as_slice(), right.as_slice()].concat())
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

fn witness_program(version: u8, program: &[u8; 32]) -> Vec<u8> {
    vec![if version == 0 { 0 } else { 0x50 + version }, 32]
        .into_iter()
        .chain(program.iter().copied())
        .collect()
}

fn negate_scalar(scalar: [u8; 32]) -> [u8; 32] {
    if scalar == [0u8; 32] {
        return scalar;
    }
    let order = BigUint::parse_bytes(
        b"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        16,
    )
    .unwrap();
    let negated = order - BigUint::from_bytes_be(&scalar);
    let bytes = negated.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn coinbase_height_script(height: u32) -> Vec<u8> {
    if (1..=16).contains(&height) {
        return vec![0x50 + height as u8, 0x00];
    }
    let mut value = height;
    let mut encoded = Vec::new();
    while value > 0 {
        encoded.push((value & 0xff) as u8);
        value >>= 8;
    }
    if encoded.is_empty() {
        encoded.push(0);
    }
    if encoded.last().unwrap() & 0x80 != 0 {
        encoded.push(0);
    }
    let mut script = vec![encoded.len() as u8];
    script.extend_from_slice(&encoded);
    script.push(0x00);
    script
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn write_compact_size(out: &mut Vec<u8>, value: usize) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }
}

fn compact_size_len(value: usize) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn decode_display_hash(value: &str) -> Result<[u8; 32]> {
    let mut bytes = hex::decode(value)?;
    ensure!(bytes.len() == 32, "invalid block hash length");
    bytes.reverse();
    Ok(bytes.try_into().unwrap())
}

fn display_hash(value: &[u8; 32]) -> String {
    let mut bytes = *value;
    bytes.reverse();
    hex::encode(bytes)
}

fn serialize_hash<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&display_hash(value))
}

fn serialize_bytes<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&hex::encode(value))
}
