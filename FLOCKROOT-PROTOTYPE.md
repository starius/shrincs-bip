# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The Schnorr signature remains in the transaction witness. SHRINCS signatures are aggregated into one Flock proof carried by the block coinbase.

This prototype answers two separate questions:

1. Can the hybrid output and block-level validation rules be made to work end to end? Yes.
2. Is the current generic Flock proof of SHRINCS verification efficient enough? Not yet. The 64-signature proof is much larger than the SHRINCS signatures it replaces. Correct native code generation makes Flock fast, but the prototype's SHRINCS adapter remains about 12 times slower than Flock's stock SHA-256 relation and full-block proving needs more memory than the test server.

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

The implemented key spend has one 64- or 65-byte BIP340 signature in its witness. It uses the BIP341 key-path transaction digest (`ext_flag = 0`). The Flock proof verifies that:

- the disclosed internal key, SHRINCS public key, PQ path, and optional `S` derive the witness program `x(Q)`;
- the SHRINCS signature is valid for the same 32-byte transaction digest.

The ordinary tapscript path is retained. Its control block opens `S` against `Q` using `I` as the internal key. A script-path spend does not require a SHRINCS proof.

## Flock relation

The Rust implementation handles the stateful Bitcoin variant of SHRINCS. It independently verifies the SHRINCS format and emits a trace of SHA-256 compression calls. A depth-4 stateful signature produces 258 SHA-256 compressions.

The proof consists of:

- the upstream Flock SHA-256 compression R1CS;
- byte bridge constraints exposing each compression's input chaining value, message block, and output chaining value;
- a wiring sumcheck binding those exposed bytes into the SHRINCS message digest, WOTS+C chains, grinding check, and stateful Merkle path;
- public checks for the PQ Merkle opening and the two EC tweaks above.

The shared first SHA-256 block `pk_seed || zeros(48)` is omitted from private traces and represented by its public midstate.

The Rust library exports `prove_block` and `verify_block`, a CLI, and the following C ABI used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Coinbase carrier

The prototype splits the proof across zero-value coinbase `OP_RETURN` outputs. Each pushed chunk starts with:

```
"FLOCKRT\0" || version_u8 || index_u32le || count_u32le || total_size_u32le
```

This demonstrates soft-fork compatibility with old nodes, but it is not a proposed final encoding. Coinbase output bytes receive base weight, so the carrier makes the measured footprint four times worse than a proper segregated Flock section.

## Measurements

All compilation and measurements ran on the 16-core `large-dev` AMD EPYC server through Nix. Flock must be compiled with native CPU features on this machine. Without `-C target-cpu=native`, Rust selected Flock's bit-by-bit software fallback for binary-field multiplication. The original measurements were therefore invalid. The corrected flake supplies the native flag to the Nix build itself.

The isolated benchmark used prefixes of 16 valid, distinct depth-4 SHRINCS statements. Proof sizes in this table are direct `BatchProof` encodings, without the block authorization wrapper.

| SHRINCS statements | Proof bytes | Prove seconds | Verify seconds |
|---:|---:|---:|---:|
| 1 | 316,440 | 0.248 | 0.098 |
| 2 | 328,627 | 0.329 | 0.107 |
| 4 | 343,265 | 0.515 | 0.107 |
| 8 | 365,533 | 0.883 | 0.120 |
| 16 | 380,925 | 1.631 | 0.146 |

Peak resident memory while proving 16 statements was about 1.0 GiB.

The largest regtest run used 64 distinct transactions and all 64 leaves of one depth-6 stateful SHRINCS key:

| Item | Result |
|---|---:|
| Flock proof | 446,038 bytes |
| Corrected native proving | 6.211 s |
| Corrected native Rust verification | 0.325 s |
| Block serialized size | 985,528 bytes |
| Block weight | 3,928,948 WU |
| Block hash | `30857981585edcc3b082c94c886b275f24accee2ef10c971c03bea2377d595a0` |

The test filled unused block space with inert coinbase `OP_RETURN` outputs to exercise near-limit block validation. The actual workload was 64 Flockroot key spends. A separate final-code run put one Flockroot key spend and one ordinary tapscript spend in the same block.

A depth-6 SHRINCS signature is 634 bytes, so the 64 unaggregated signatures total 40,576 bytes. The 446,038-byte proof is about 11 times larger even before accounting for its base-weight coinbase carrier. Thus this Flock instantiation does not currently provide compression.

The corrected 64-signature relation proves 16,640 SHA-256 compressions at about 2,679 compressions per second. The proof is byte-identical to the proof produced by the generic-CPU build.

The proof size is dominated by the Ligerito opening:

| Serialized component | Bytes |
|---|---:|
| Complete block proof | 446,038 |
| Public block authorizations | 22,088 |
| SHRINCS batch proof | 423,949 |
| PCS opening | 415,536 |
| Ligerito part of PCS opening | 411,416 |
| Initial Ligerito proof | 297,184 |
| Recursive Ligerito proofs | 104,208 |
| SHRINCS metadata | 3,272 |
| Zerocheck | 2,920 |
| Lincheck | 1,360 |
| Wiring sumcheck | 792 |
| Commitment | 64 |

All SHRINCS statements are batched into one Flock commitment, one R1CS proof, one wiring sumcheck, and one PCS opening. The 64-signature relation has 16,640 real SHA-256 compressions, padded to 32,768 circuit slots. The bridge uses a 65,536-bit block for each compression, so the complete circuit has `2^31` logical bits. Flock's stock SHA-256 relation uses a 32,768-bit block and would have one fewer circuit dimension for the same batch.

The cryptographic proof grows slowly as the batch doubles. There is also linear growth from per-signature public data and SHRINCS metadata.

| Statements | Direct batch proof bytes |
|---:|---:|
| 1 | 316,440 |
| 16 | 380,925 |
| 32 | 399,437 |
| 64 | 424,813 |
| 128 | 445,485 |
| 256 | 467,341 |

The 32- through 256-statement rows repeat one valid statement and measure proof geometry only. They are not tests of stateful key reuse.

An isolated benchmark of Flock's stock SHA-256 relation on the same native build produced:

| SHA-256 compressions | Circuit `m` | Proof bytes | Prove seconds | Verify seconds | Compressions/s |
|---:|---:|---:|---:|---:|---:|
| 16,640 | 30 | 395,055 | 0.515 | 0.0063 | 32,317 |
| 129,000 | 32 | 435,567 | 1.834 | 0.0059 | 70,352 |

The stock relation is faster because it uses Flock's fused SHA witness and matrix generation, has no byte bridge or SHRINCS wiring sumcheck, and does not run the prototype's full pre-proof R1CS check. A 258,000-compression stock benchmark, approximately the SHA workload of 1,000 depth-4 signatures, was OOM-killed at about 20.7 GiB resident memory on the 30 GiB server while roughly 10 GiB was already in use. Large batches need a lower-memory prover or several independently proved chunks.

The prototype currently uses Flock's `Fast` Ligerito profile, which targets 100-bit soundness. A consensus construction needs an explicitly justified security profile; the current choice is only for this feasibility measurement.

## Regtest artifacts

Artifacts are retained on `large`:

```
/tmp/flockroot-regtest-64-artifacts
/tmp/flockroot-regtest-script-artifacts
```

The 64-spend output was:

```
address:       bcrt1zfnd6uau46f366uhta47ccwutqxlyyvpusgjktq0gr54zqeun46lqtur58g
scriptPubKey:  52204cdbae7795d263ad72ebed7d8c3b8b01be42303c82256581e81d2a206793aebe
funding txid:  59af1dd3c2cd4ec1a178cabf8ca7a869a0d067a3d8f204e12674234327195150
```

The artifact directories contain the EC and SHRINCS private keys, funding transaction, every spending transaction, serialized proof, full block, and metrics. These are deterministic test keys and must not be used for funds.

## Validation performed

- Rust native verification matches a deterministic Python SHRINCS vector.
- Rust rejects altered SHRINCS signatures and altered messages.
- `cargo test --all-targets` passes.
- `nix build .` produces the CLI, static library, and C header.
- Bitcoin Core's 733 C++ unit tests pass.
- A missing Flock proof is rejected with `bad-flockroot-proof`.
- A byte-corrupted proof is rejected with `bad-flockroot-proof`.
- The valid near-limit block is accepted independently by two disconnected nodes.
- A normal tapscript spend from a Flockroot output is accepted without adding a PQ statement.

## Prototype limitations

- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The coinbase carrier is not a final Flock serialization or commitment design.
- The proof format is Rust `bincode`, not a stable consensus encoding.
- Only stateful SHRINCS verification is proved.
- The current circuit, proof size, proving time, and verification time are not suitable for deployment.
- The wiring verifier rebuilds a dense weight table, so this part is not succinct in verifier work.
- Mempool, mining-template, fee, and relay integration are not implemented. Tests construct blocks directly.
- The Flockroot tapscript path does not support an annex in this prototype.
- The SHRINCS internal hash width remains 16 bytes, as requested for this feasibility experiment.

## Reproduction

Rust:

```sh
nix build .
./result/bin/flockroot prove-block --authorizations authorizations.json --output proof.bin
./result/bin/flockroot verify-block --proof proof.bin
```

Bitcoin Core is in `/home/user/bitcoin/flock`. It is configured with `FLOCKROOT_ROOT` pointing to the Rust Nix result. The functional test is `test/functional/feature_flockroot.py`.
