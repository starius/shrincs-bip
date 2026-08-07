# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The Schnorr signature remains in the transaction witness. The SHRINCS signatures for all Flockroot key spends in a block are proved together by one Flock proof.

The prototype works end to end, but the current Flock proof is not a compression of the underlying SHRINCS signatures. For 64 spends, the optimized proof is 229,414 bytes while the 64 depth-6 SHRINCS signatures are 40,576 bytes. The important result is now clearer: batching works, and the cryptographic proof grows slowly, but the Ligerito opening has a roughly 150--200 kB floor at this circuit size.

## Construction

For internal EC key `P`, PQ authorization root `K`, and ordinary tapscript root `S`:

```
J = P + H_FlockrootHybridTweak(x(P) || K) * G
I = the even-Y x-only representation of J
Q = I + H_TapTweak(x(I) || S) * G
scriptPubKey = OP_2 <x(Q)>
```

The current single-SHRINCS construction sets `K` to this typed leaf:

```
PQLeaf = H_FlockrootPQLeaf(version_0 || shrincs_public_key)
```

The implemented key spend has a 64- or 65-byte BIP340 signature as the first witness item. It uses the BIP341 key-path transaction digest (`ext_flag = 0`). Native validation checks that the disclosed internal EC key, public `K`, and optional `S` derive the witness program `x(Q)`. The Flock proof verifies that:

- the hidden SHRINCS public key hashes to the published `K`;
- the SHRINCS signature is valid for the same 32-byte transaction digest.

The proof relation currently supports the direct leaf above and rejects a nonempty hidden PQ Merkle path. Supporting multiple PQ leaves would additionally require proving every branch hash and its ordering inside Flock.

The ordinary tapscript path is retained. Its control block opens `S` against `Q` using `I` as the internal key. A script-path spend does not require a SHRINCS proof.

## Flock relation

The Rust implementation handles the stateful Bitcoin variant of SHRINCS. It independently verifies the SHRINCS format and emits a trace of SHA-256 compression calls. A depth-6 signature with the committed-key relation produces 262 SHA-256 compressions.

The proof consists of:

- the upstream Flock SHA-256 compression R1CS;
- byte bridge constraints exposing each compression's input chaining value, message block, and output chaining value;
- a wiring sumcheck binding those exposed bytes into the SHRINCS message digest, WOTS+C chains, grinding check, and stateful Merkle path;
- a tagged SHA-256 leaf hash binding the hidden SHRINCS public key to the public PQ root.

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
| 1 | 262 | 25 | 159,850 | 0.15 | 0.10 | 118 MiB |
| 2 | 524 | 26 | 166,350 | 0.19 | 0.10 | 195 MiB |
| 4 | 1,048 | 27 | 175,558 | 0.27 | 0.10 | 332 MiB |
| 8 | 2,096 | 28 | 190,414 | 0.40 | 0.12 | 588 MiB |
| 16 | 4,192 | 29 | 198,254 | 0.70 | 0.15 | 1.02 GiB |
| 32 | 8,384 | 30 | 208,654 | 1.24 | 0.23 | 1.94 GiB |
| 64 | 16,768 | 31 | 229,414 | 2.31 | 0.36 | 3.80 GiB |
| 128 | 33,536 | 32 | 243,398 | 4.76 | 0.59 | 7.63 GiB |
| 256 | 67,072 | 33 | 263,654 | 10.14 | 1.10 | 15.11 GiB |

The proof is not linear in the number of signatures. From 64 to 256 statements, the SHA workload grows fourfold while the complete proof grows by 34,240 bytes. Prover memory and time are approximately linear in the padded circuit size, which is the practical limit for large blocks.

There is a small genuinely linear part in the serialized statement:

- 65 bytes per spend for the internal EC key, 32-byte PQ root, and optional-script-root marker;
- 27 bytes per spend for the SHRINCS leaf index, grinding counter, leaf depth, and grinding digest.

This is 92 public bytes per spend in the direct-leaf construction. The SHRINCS key is now proof witness data and is not serialized in the public block authorization. Compared with the previous 89-byte opening, replacing the 48-byte key and eight-byte empty-path vector encoding with a 32-byte PQ root saves exactly 24 bytes per spend. The 27-byte SHRINCS metadata remains public because it determines the current trace shape.

The complete serialized proof is not guaranteed to shrink by exactly this amount in one run. Ligerito opens transcript-selected Merkle positions, and the number of distinct authentication nodes depends on those positions. In matched old/new runs over the same 64 distinct addresses, removing 1,536 public bytes changed the complete proof from 228,870 to 229,414 bytes because the new transcript selected 2,080 bytes of additional Ligerito authentication nodes. Across batch sizes 1 through 64, the new proof was smaller in five of seven measurements. The 24-byte structural saving is linear; the Merkle multiproof variation is not.

### Ligerito profiles

The same 64 statements give:

| Profile | Claimed soundness | Proof bytes | Prove seconds | Verify seconds | Peak prover RSS |
|---|---:|---:|---:|---:|---:|
| Fast | 100 bit | 426,582 | 2.12 | 0.34 | 3.27 GiB |
| Slim | 100 bit | 229,414 | 2.37 | 0.36 | 3.80 GiB |
| Secure | 120 bit | 625,646 | 2.16 | 0.38 | 3.27 GiB |

The prototype fixes block proofs to `Slim` because this experiment is about minimum footprint. A consensus proposal cannot silently use this choice: 100-bit soundness and the upstream soundness analysis need explicit review. The available 120-bit profile is almost three times larger.

### Proof breakdown

For the 64-spend `Slim` proof:

| Serialized component | Bytes |
|---|---:|
| Complete block proof | 229,414 |
| Public block authorizations | 4,168 |
| SHRINCS batch proof | 225,245 |
| PCS opening | 218,368 |
| Ligerito part of PCS opening | 214,248 |
| Initial Ligerito proof | 129,888 |
| Recursive Ligerito roots | 168 |
| Recursive Ligerito proofs | 74,760 |
| Final Ligerito proof | 8,048 |
| Ligerito sumcheck | 1,032 |
| SHRINCS metadata | 1,736 |
| Zerocheck | 2,920 |
| Lincheck | 1,360 |
| Wiring sumcheck | 792 |
| Commitment | 64 |

The 64-signature relation has 16,768 real SHA-256 compressions, padded to 32,768 circuit slots. The byte bridge uses a 65,536-bit block per compression, so the complete circuit has `2^31` logical bits. Flock's stock SHA-256 relation uses a 32,768-bit block and has one fewer circuit dimension for the same batch.

An isolated stock-SHA run with the same `Slim` profile and 16,768 compressions produced a 204,391-byte proof in 0.567 seconds and verified in 0.0055 seconds. Its prover processed about 29,584 compressions/s. The complete SHRINCS relation processed about 7,260 compressions/s in the corresponding 2.31-second run. The remaining difference comes from the doubled bridge circuit, the SHRINCS wiring argument, and public relation reconstruction.

The byte bridge cannot simply pack 16 bytes into one field word. The current wiring proof needs independently addressable bytes, while multiplication in `GF(2^128)` mixes basis coordinates. Removing the extra circuit dimension needs a bit-level/ring-switch wiring argument or a memory/permutation argument over SHA input and output slots. It is not a serialization tweak.

### Regtest block

The final regtest block contains 64 Flockroot key spends and one ordinary Flockroot tapscript spend. The near-limit version is padded with inert coinbase outputs to exercise full-block serialization and validation.

| Item | Result |
|---|---:|
| Flock proof | 229,414 bytes |
| Proof carrier including header | 229,423 bytes |
| Unpadded workload block | 238,012 bytes / 250,483 WU |
| Near-limit block | 1,159,737 bytes / 3,937,383 WU |
| Prove, including CLI overhead | 2.305 s |
| Core validation, node 0 | 0.439 s |
| Core validation, node 1 | 0.449 s |
| Block hash | `1652be1d2169c95c339ffdb697462e2b507b125b173a0306ac3d11ba9d206fa9` |

A depth-6 SHRINCS signature is 634 bytes, so 64 unaggregated signatures total 40,576 bytes. The optimized proof is still 5.65 times larger. Flockroot is therefore not footprint-competitive with putting these SHRINCS signatures directly in witness.

## PQ-root boundary assessment

Hashing the per-spend opening records to one root does not remove them: a verifier still needs the records unless Flock proves their contents and their relation to the on-chain key.

The prototype now publishes only the internal EC key and PQ root needed by native secp256k1 validation. The 48-byte SHRINCS public key is non-public Flock witness data. Flock proves both that this key hashes to the public PQ root and that it verifies the SHRINCS signature. It therefore removes the SHRINCS key from the plain authorization without proving secp256k1 arithmetic inside Flock. This does not claim that the proof system hides the witness cryptographically.

This saves 24 public bytes per spend in the implemented direct-leaf construction. A future multiple-algorithm tree could also hide its `32 * depth` sibling hashes, but the relation would have to prove branch ordering as well as the hashes. That extension is not implemented; nonempty hidden paths are rejected.

Hiding the remaining 27-byte SHRINCS metadata would require a fixed-shape circuit for private leaf indices, grinding choices, WOTS chain starts, and variable Merkle depths. The next material size target is therefore the Ligerito/bridge proof, not this metadata.

## Regtest artifacts

Artifacts are retained on `large`:

```
/tmp/flockroot-regtest-hidden-root-artifacts
/tmp/flockroot-regtest-hidden-root
```

The 64-spend output is:

```
address:       bcrt1zfnd6uau46f366uhta47ccwutqxlyyvpusgjktq0gr54zqeun46lqtur58g
scriptPubKey:  52204cdbae7795d263ad72ebed7d8c3b8b01be42303c82256581e81d2a206793aebe
funding txid:  f6a94bbdd7e111127ae6738da8cd015ab948e2fa82851c8524f9912bec1d426a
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
- Changing the published PQ root and recomputing the expected EC output key is rejected because the hidden SHRINCS key no longer opens that root.
- A second proof carrier is rejected with `bad-flockroot-spend`.
- The valid near-limit block is accepted independently by two disconnected nodes.
- The 64 key spends use 64 distinct internal EC keys and output addresses.
- A normal tapscript spend from a Flockroot output is accepted without adding a PQ statement.

## Prototype limitations

- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The witness carrier is a prototype, not a final Flock serialization design.
- The proof format is canonicalized Rust `bincode`, not a stable consensus encoding.
- Only stateful SHRINCS verification is proved.
- Only the direct SHRINCS PQ root is supported; hidden nonempty PQ paths are rejected.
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
