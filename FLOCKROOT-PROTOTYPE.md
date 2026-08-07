# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The Schnorr signature remains in the transaction witness. The SHRINCS signatures for all Flockroot key spends in a block are proved together by one Flock proof.

The prototype works end to end, but the current Flock proof is not a compression of the underlying SHRINCS signatures. For 64 spends, the optimized proof is 228,742 bytes while the 64 depth-6 SHRINCS signatures are 40,576 bytes. The important result is now clearer: batching works, and the cryptographic proof grows slowly, but the Ligerito opening has a roughly 150--200 kB floor at this circuit size.

## Construction

For internal EC key `P`, PQ authorization root `K`, and ordinary tapscript root `S`:

```
J = P + H_FlockrootHybridTweak(x(P) || K) * G
I = the even-Y x-only representation of J
Q = I + H_TapTweak(x(I) || S) * G
scriptPubKey = OP_2 <x(Q)>
```

`K` is a sorted Merkle tree of typed leaves:

```
PQLeaf = H_FlockrootPQLeaf(version_0 || shrincs_public_key)
```

The implemented key spend has a 64- or 65-byte BIP340 signature as the first witness item. It uses the BIP341 key-path transaction digest (`ext_flag = 0`). The Flock proof verifies that:

- the disclosed internal key, SHRINCS public key, PQ path, and optional `S` derive the witness program `x(Q)`;
- the SHRINCS signature is valid for the same 32-byte transaction digest.

The ordinary tapscript path is retained. Its control block opens `S` against `Q` using `I` as the internal key. A script-path spend does not require a SHRINCS proof.

## Flock relation

The Rust implementation handles the stateful Bitcoin variant of SHRINCS. It independently verifies the SHRINCS format and emits a trace of SHA-256 compression calls. A depth-6 signature produces 260 SHA-256 compressions.

The proof consists of:

- the upstream Flock SHA-256 compression R1CS;
- byte bridge constraints exposing each compression's input chaining value, message block, and output chaining value;
- a wiring sumcheck binding those exposed bytes into the SHRINCS message digest, WOTS+C chains, grinding check, and stateful Merkle path;
- public checks for the PQ Merkle opening and the two EC tweaks above.

All statements share one Flock commitment, one R1CS proof, one wiring sumcheck, and one PCS opening. This is genuine Flock batching, not a concatenation of independent proofs.

The shared first SHA-256 block `pk_seed || zeros(48)` is omitted from the trace and represented by its public midstate. Witness generation uses Flock's fused SHA witness and matrix generation. The SHRINCS wiring weights remain sparse during both proving and verification.

The Rust library exports `prove_block` and `verify_block`, a CLI, and the following C ABI used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Segregated proof carrier

The proof is carried by exactly one Flockroot key-spend witness:

```
<BIP340 signature>
"FLOCKRT\0" || version_u8 || proof
```

The second item is part of an existing SegWit witness serialization and is covered by the block witness commitment. It therefore receives witness weight rather than base weight. Adding it does not change the transaction ID or the key-path sighash. Multiple proof carriers, unsupported carrier versions, oversized proofs, and a carrier without a corresponding block proof statement are rejected.

This is still a prototype encoding. A deployed design needs a versioned, bounded consensus serialization and miner/template integration.

## Measurements

All compilation and measurements ran through Nix on `large`, a 16-vCPU AMD EPYC Rome server with 30 GiB RAM. Flock must be compiled with native CPU features on this machine. Without `-C target-cpu=native`, Rust selects Flock's bit-by-bit software fallback for binary-field multiplication.

### Batch scaling

These runs use the compact `Slim` profile and valid depth-6 SHRINCS statements. The 128- and 256-statement rows repeat the 64 statements to measure proof geometry; they are not valid stateful-wallet usage.

| Statements | SHA-256 compressions | Circuit `m` | Proof bytes | Prove seconds | Verify seconds | Peak prover RSS |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 260 | 25 | 158,818 | 0.15 | 0.10 | 117 MiB |
| 2 | 520 | 26 | 166,206 | 0.19 | 0.10 | 194 MiB |
| 4 | 1,040 | 27 | 174,822 | 0.28 | 0.11 | 335 MiB |
| 8 | 2,080 | 28 | 189,326 | 0.40 | 0.12 | 587 MiB |
| 16 | 4,160 | 29 | 198,318 | 0.74 | 0.15 | 1.01 GiB |
| 32 | 8,320 | 30 | 211,310 | 1.33 | 0.23 | 1.93 GiB |
| 64 | 16,640 | 31 | 228,742 | 2.42 | 0.32 | 3.80 GiB |
| 128 | 33,280 | 32 | 246,662 | 5.26 | 0.58 | 7.60 GiB |
| 256 | 66,560 | 33 | 270,630 | 11.31 | 1.06 | 15.14 GiB |

The proof is not linear in the number of signatures. From 64 to 256 statements, the SHA workload grows fourfold while the complete proof grows by 41,888 bytes. Prover memory and time are approximately linear in the padded circuit size, which is the practical limit for large blocks.

There is a small genuinely linear part in the serialized statement:

- 89 bytes per spend for the internal EC key, 48-byte SHRINCS public key, PQ path length, and optional-script-root marker;
- 27 bytes per spend for the SHRINCS leaf index, grinding counter, leaf depth, and grinding digest.

This is 116 bytes per spend with an empty PQ path. The earlier encoding also repeated the output key and message and encoded fixed arrays as JSON-style strings. Removing those copies saved exactly 17,920 bytes in the 64-spend proof.

### Ligerito profiles

The same 64 statements give:

| Profile | Claimed soundness | Proof bytes | Prove seconds | Verify seconds | Peak prover RSS |
|---|---:|---:|---:|---:|---:|
| Fast | 100 bit | 428,086 | 2.15 | 0.33 | 3.27 GiB |
| Slim | 100 bit | 228,742 | 2.45 | 0.35 | 3.80 GiB |
| Secure | 120 bit | 629,614 | 2.13 | 0.33 | 3.27 GiB |

The prototype fixes block proofs to `Slim` because this experiment is about minimum footprint. A consensus proposal cannot silently use this choice: 100-bit soundness and the upstream soundness analysis need explicit review. The available 120-bit profile is almost three times larger.

### Proof breakdown

For the 64-spend `Slim` proof:

| Serialized component | Bytes |
|---|---:|
| Complete block proof | 228,742 |
| Public block authorizations | 5,704 |
| SHRINCS batch proof | 223,037 |
| PCS opening | 216,160 |
| Ligerito part of PCS opening | 212,040 |
| Initial Ligerito proof | 129,248 |
| Recursive Ligerito proofs | 73,512 |
| SHRINCS metadata | 1,736 |
| Zerocheck | 2,920 |
| Lincheck | 1,360 |
| Wiring sumcheck | 792 |
| Commitment | 64 |

The 64-signature relation has 16,640 real SHA-256 compressions, padded to 32,768 circuit slots. The byte bridge uses a 65,536-bit block per compression, so the complete circuit has `2^31` logical bits. Flock's stock SHA-256 relation uses a 32,768-bit block and has one fewer circuit dimension for the same batch.

An isolated stock-SHA run with the same `Slim` profile and 16,640 compressions produced a 204,391-byte proof in 0.595 seconds and verified in 0.0064 seconds. Its prover processed about 27,978 compressions/s. The complete SHRINCS relation processed about 6,876 compressions/s in the corresponding 2.42-second run. The remaining difference comes from the doubled bridge circuit, the SHRINCS wiring argument, and public relation reconstruction.

The byte bridge cannot simply pack 16 bytes into one field word. The current wiring proof needs independently addressable bytes, while multiplication in `GF(2^128)` mixes basis coordinates. Removing the extra circuit dimension needs a bit-level/ring-switch wiring argument or a memory/permutation argument over SHA input and output slots. It is not a serialization tweak.

### Regtest block

The final regtest block contains 64 Flockroot key spends and one ordinary Flockroot tapscript spend. The near-limit version is padded with inert coinbase outputs to exercise full-block serialization and validation.

| Item | Result |
|---|---:|
| Flock proof | 228,742 bytes |
| Proof carrier including header | 228,751 bytes |
| Unpadded workload block | 237,340 bytes / 249,811 WU |
| Near-limit block | 1,159,065 bytes / 3,936,711 WU |
| Prove, including CLI overhead | 2.415 s |
| Core validation, node 0 | 0.419 s |
| Core validation, node 1 | 0.441 s |
| Block hash | `614e6327a96d481a785b57e493bc1f263b5cbc2ab3b5960e93655e1db23326cb` |

A depth-6 SHRINCS signature is 634 bytes, so 64 unaggregated signatures total 40,576 bytes. The optimized proof is still 5.64 times larger. Flockroot is therefore not footprint-competitive with putting these SHRINCS signatures directly in witness.

## Private opening data assessment

Hashing the per-spend opening records to one root does not remove them: a verifier still needs the records unless Flock proves their contents and their relation to the on-chain key.

Moving the full opening into the proof witness would require the Flock relation to prove secp256k1 tweak arithmetic for `Q`, including non-native field and group operations. Hiding the 27-byte SHRINCS metadata would also require a fixed-shape circuit for private leaf indices, grinding choices, WOTS chain starts, and variable Merkle depths. Both changes are much larger than the bytes they save in the current proof.

A narrower future optimization is possible: publish the 32-byte PQ root, keep the 48-byte SHRINCS key and its PQ path private, and prove their Merkle opening in Flock. Native code could still verify the EC tweaks using the public PQ root. For the current empty path this saves only 24 bytes per spend, or 1,536 bytes for the 64-spend batch, while adding another SHA relation. It matters only if multi-algorithm PQ paths are expected to be deep.

The next material size target is therefore the Ligerito/bridge proof, not the public opening metadata.

## Regtest artifacts

Artifacts are retained on `large`:

```
/tmp/flockroot-regtest-improved-artifacts
/tmp/flockroot-regtest-improved
```

The 64-spend output is:

```
address:       bcrt1zfnd6uau46f366uhta47ccwutqxlyyvpusgjktq0gr54zqeun46lqtur58g
scriptPubKey:  52204cdbae7795d263ad72ebed7d8c3b8b01be42303c82256581e81d2a206793aebe
funding txid:  c5e02f728f15eadda4e49ffde86bc77b5be05c20f1894b933988449e534ba12f
```

The artifact directory contains the EC and SHRINCS private keys, funding transaction, every spending transaction, serialized proof, full block, and metrics. These are deterministic test keys and must not be used for funds.

## Validation performed

- Rust native verification matches a deterministic Python SHRINCS vector.
- Rust rejects altered SHRINCS signatures and altered messages.
- `cargo test --all-targets` passes.
- `nix build .` produces the CLI, static library, and C header.
- Bitcoin Core's 733 C++ unit tests pass.
- A missing Flock proof is rejected with `bad-flockroot-proof`.
- A byte-corrupted proof is rejected with `bad-flockroot-proof`.
- A second proof carrier is rejected with `bad-flockroot-spend`.
- The valid near-limit block is accepted independently by two disconnected nodes.
- A normal tapscript spend from a Flockroot output is accepted without adding a PQ statement.

## Prototype limitations

- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The witness carrier is a prototype, not a final Flock serialization design.
- The proof format is canonicalized Rust `bincode`, not a stable consensus encoding.
- Only stateful SHRINCS verification is proved.
- The 100-bit `Slim` profile is not justified for consensus use.
- Prover memory grows to about 15 GiB at 256 statements and prevents a realistic all-spend full-block test on this server.
- Mempool, mining-template, fee, and relay integration are not implemented. Tests construct blocks directly.
- The Flockroot tapscript path does not support an annex in this prototype.
- The SHRINCS internal hash width remains 16 bytes, as requested for this feasibility experiment.

## Reproduction

Rust:

```sh
nix build .
./result/bin/flockroot prove-block --authorizations authorizations.json --output proof.bin
./result/bin/flockroot verify-block --authorizations authorizations.json --proof proof.bin
```

Bitcoin Core is in `/home/user/bitcoin/flock`. It is configured with `FLOCKROOT_ROOT` pointing to the Rust Nix result. The functional test is `test/functional/feature_flockroot.py`.
