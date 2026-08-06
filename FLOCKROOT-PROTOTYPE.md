# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The Schnorr signature remains in the transaction witness. SHRINCS signatures are aggregated into one Flock proof carried by the block coinbase.

This prototype answers two separate questions:

1. Can the hybrid output and block-level validation rules be made to work end to end? Yes.
2. Is the current generic Flock proof of SHRINCS verification efficient enough? No. The proof is much larger than the SHRINCS signatures it replaces, and proving and verification are too slow for normal Bitcoin block loads.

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

All compilation and measurements ran on `large-dev` through Nix. The isolated benchmark used prefixes of 16 valid, distinct depth-4 SHRINCS authorizations.

| SHRINCS statements | Proof bytes | Prove seconds | Verify seconds |
|---:|---:|---:|---:|
| 1 | 315,930 | 3.881 | 0.390 |
| 2 | 329,806 | 7.872 | 0.478 |
| 4 | 346,094 | 16.102 | 0.734 |
| 8 | 368,046 | 33.487 | 0.996 |
| 16 | 387,862 | 69.917 | 1.730 |

Peak resident memory while proving 16 statements was about 1.0 GiB.

The largest regtest run used 64 distinct transactions and all 64 leaves of one depth-6 stateful SHRINCS key:

| Item | Result |
|---|---:|
| Flock proof | 446,038 bytes |
| Proving | 308.594 s |
| Core proof verification, node 0 | 5.755 s |
| Core proof verification, node 1 | 5.706 s |
| Block serialized size | 985,528 bytes |
| Block weight | 3,928,948 WU |
| Block hash | `30857981585edcc3b082c94c886b275f24accee2ef10c971c03bea2377d595a0` |

The test filled unused block space with inert coinbase `OP_RETURN` outputs to exercise near-limit block validation. The actual workload was 64 Flockroot key spends. A separate final-code run put one Flockroot key spend and one ordinary tapscript spend in the same block.

A depth-6 SHRINCS signature is 634 bytes, so the 64 unaggregated signatures total 40,576 bytes. The 446,038-byte proof is about 11 times larger even before accounting for its base-weight coinbase carrier. Thus this Flock instantiation does not currently provide compression.

Proving scales at roughly 4.8 seconds per authorization at 64 statements. Linear extrapolation gives about 80 minutes for 1,000 inputs. This is an inference, not a measured 1,000-input result.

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
