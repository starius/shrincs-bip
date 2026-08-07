# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The transaction witness is exactly a Taproot-style 64- or 65-byte EC signature. SHRINCS public keys and signatures do not appear in transaction witnesses. One Flock proof in the block proves all companion PQ authorizations.

The prototype works end to end for both SHRINCS paths. A regtest block containing 63 stateful authorizations, one stateless authorization, and one ordinary script-path spend was accepted independently by two nodes.

The result is useful but not yet block-scale. The mixed 64-spend proof is 225,147 bytes. A pure batch of 64 stateless signatures is 248,349 bytes and takes 12.5 seconds to prove. A 128-stateless-signature batch exhausted this server's available memory after reaching about 21.3 GiB RSS.

## Construction

Let:

- `P` be an even-Y Taproot internal EC key;
- `K` be the root of the mandatory PQ tree;
- `S` be an optional ordinary tapscript tree root;
- `T = K` when there is no ordinary script tree;
- `T = H_TapBranch(sort(K, S))` otherwise.

The output uses the standard Taproot tweak:

```
u = H_TapTweak(x(P) || T)
Q = P + u * G
scriptPubKey = OP_2 <x(Q)>
```

The prototype grinds the internal key until `Q` has even Y. This lets the block verifier lift `x(Q)` to the actual output point and recover:

```
P = Q - u * G
```

The block proof publishes only `u`, 32 bytes per key spend. Flock proves that `u` is the Taproot tweak of the recovered `P` and a tree root containing the hidden SHRINCS public key.

The current single-SHRINCS PQ leaf is:

```
K = H_FlockrootPQLeaf(version_0 || shrincs_public_key)
```

For a key spend:

1. Native script validation verifies the BIP340 signature against `x(Q)` using the BIP341 key-path digest (`ext_flag = 0`).
2. Block validation reads `u` from the Flock proof and recovers even-Y `P = Q - u*G`.
3. Flock proves `u = H_TapTweak(x(P) || K)` for a hidden SHRINCS public key.
4. The same Flock relation proves a valid stateful or stateless SHRINCS signature over the transaction digest.

An ordinary script tree is combined with the PQ root as a normal depth-1 TapBranch. A script-path control block therefore contains the internal key and the PQ root as one sibling. The regtest script-path witness is:

```
<OP_TRUE script> <leaf_version || internal_key || pq_root>
```

No PQ proof is required for a script-path spend. Proving a key spend from an output that also has an ordinary script tree is not implemented yet; that requires proving the hidden sorted TapBranch inside Flock.

## Proof placement

Every Flockroot key-spend transaction has one witness element:

```
<64-byte BIP340 signature>
```

The aggregate proof is carried once in a coinbase output:

```
OP_RETURN <"FLOCKRT\0" || version_u8 || proof>
```

This fixes the earlier prototype mistake of placing a PQ opening or proof carrier in a spending transaction witness. Missing, corrupted, duplicate, unsupported-version, oversized, or unneeded coinbase proof carriers are rejected.

An `OP_RETURN` output pays base weight, so this is deliberately only a softfork-compatible prototype transport. A deployable Flock section would need a versioned consensus serialization and a decision about weight treatment.

## Flock relation

The Rust code independently implements SHRINCS verification and translates it into SHA-256 compression traces. It supports:

- the stateful WOTS+C and FXMSS path;
- the 5,776-byte stateless FORS, WOTS-TW, XMSS, and hypertree path;
- a mixed batch containing either path;
- a hidden 48-byte SHRINCS public key;
- the PQ leaf hash and TapTweak binding.

A committed-key depth-6 stateful signature over a 32-byte Bitcoin digest uses 264 SHA-256 compressions. The stateless signature in the mixed regtest uses 1,536 compressions. The exact stateless count depends on the WOTS-TW chain starts.

The proof consists of:

- Flock's SHA-256 compression R1CS;
- byte bridge constraints exposing each compression's input state, message block, and output;
- a wiring sumcheck binding those bytes into the SHRINCS hash graph;
- one shared commitment, zerocheck, lincheck, wiring proof, and PCS opening for the batch.

This is one batched Flock proof, not a concatenation of per-signature proofs.

The Rust library exports `prove_block` and `verify_block`, a CLI, and this C ABI used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Measurements

Compilation and measurements ran through Nix on `large`, a 16-vCPU AMD EPYC Rome server with 30 GiB RAM. The Rust build uses `-C target-cpu=native`; without it, Flock uses a much slower software path for binary-field multiplication.

### Final mixed regtest

The workload has 64 key spends (63 stateful and one stateless) and one script-path spend.

| Item | Result |
|---|---:|
| Aggregate proof | 225,147 bytes |
| Coinbase carrier including header | 225,156 bytes |
| Public tweak authorizations | 2,056 bytes |
| SHRINCS metadata | 2,077 bytes |
| SHA-256 compressions | 18,168 |
| Unpadded workload block | 233,791 bytes / 921,787 WU |
| Near-limit block | 987,201 bytes / 3,935,427 WU |
| Prove, including CLI overhead | 2.673 s |
| Core validation, node 0 | 0.450 s |
| Core validation, node 1 | 0.471 s |
| Block hash | `0d2717f116f755775d1778359d45701153150150d067c96f5e31e290a68e1d55` |

The private SHRINCS signatures represented by this proof total 45,718 bytes: 63 depth-6 stateful signatures at 634 bytes plus one 5,776-byte stateless signature. The proof is about 4.92 times larger.

For comparison, an all-stateful 64-spend proof under the final relation is 225,030 bytes, contains 16,896 compressions, and takes 2.35 seconds to prove.

### Stateless scaling

These are generic public-key Flock proofs over repeated valid stateless test vectors. Repetition measures circuit and proof geometry; it is not a wallet usage pattern. These rows do not include the block protocol's 32-byte Taproot tweak per spend.

| Signatures | SHA-256 compressions | Proof bytes | Prove seconds |
|---:|---:|---:|---:|
| 1 | 1,577 | 175,137 | 0.284 |
| 2 | 3,154 | 189,901 | 0.435 |
| 4 | 6,308 | 197,973 | 0.754 |
| 8 | 12,616 | 207,973 | 1.293 |
| 16 | 25,232 | 223,581 | 2.586 |
| 32 | 50,464 | 235,453 | 5.652 |
| 64 | 100,928 | 248,349 | 12.492 |
| 128 | 201,856 | OOM | 21.3 GiB RSS before kill |

The cryptographic proof grows slowly, but prover time and memory grow approximately linearly with the padded circuit. This implementation therefore does not yet support thousands of stateless signatures in one block.

### Linear public data

Flock proof size is not the only serialized component. The current block object also contains:

- 32 bytes per spend for the Taproot tweak `u`;
- 31 bytes per stateful signature for trace-shape metadata;
- 116 bytes per stateless signature for trace-shape metadata.

The metadata makes private, data-dependent WOTS chain lengths and Merkle directions reproducible to the verifier. Removing it requires a fixed-shape circuit with private selectors.

The remaining 32-byte tweak is more fundamental in this hash-only design. Native secp256k1 validation needs it to recover `P` from `Q`. Removing it while keeping a one-element transaction witness would require proving the secp256k1 relation inside Flock, or another construction that avoids recovering `P`. A constant-size hash-only proof cannot let the verifier reconstruct an arbitrary independent scalar for every spend.

### Backend experiment

Flock `main` is pinned at `879072249e52b8b9054bf0c6a034cec20f8f6fc7`. The unmerged `circuits` branch at `123d47520bc1e03703938dc8928c39a13cd6a733` was also tested.

It reduced the 64-stateless prove time from 12.5 to 10.6 seconds, with essentially unchanged proof size, but the 128-signature run still exhausted memory. Its integer-lane mode cannot be enabled by setting one parameter on the old single-table API; the witness must be compacted and proved through the branch's newer circuit interface. The prototype therefore remains on Flock `main`.

## Exact witnesses

The first key spend in the final block has one 64-byte element:

```
4d5645bb186075bd78aeaac5ab7aebbafa30dd947c60fe20ef4d0ba4d0ee8fbcf40212c7264bd0131b837120597a74343f3b104f53841477ac3e1d0e9c9e6f25
```

The script-path test has two elements of 1 and 65 bytes:

```
51
c08a93046d22897b40361bcd154301ff4b7ed3c170c45e44d445d2ae2ae38947d7a903702aae2f8f43368ad6d7c0160dae2ea0ae446df10b7b653198ef022c61a6
```

The 65-byte control block is `0xc0 || internal_key || pq_root`.

## Regtest artifacts

Artifacts are retained on `large`:

```
/tmp/flockroot-mixed-artifacts
```

Important identifiers:

```
address:       bcrt1z3nhpa4ur47qn5le42zn8rdsyxg8wj42qzryspg5zjr8uza3ymycsqxe4ns
scriptPubKey:  52208cee1ed783af813a7f3550a671b604320ee9554010c900a28290cfc17624d931
funding txid:  29fc05c5432e67c251e8320fb0536c68dedaaf938fb4c19160ac7e8fe54e39f4
```

The directory contains deterministic EC and SHRINCS private keys, the funding transaction, all spending transactions, the serialized proof, the full block, and metrics. The keys are test-only.

## Validation performed

- Rust stateful verification matches the existing Python reference vector.
- Rust stateless verification matches a newly generated Python reference vector.
- Altered stateful and stateless signatures are rejected.
- Standalone Flock proofs verify for both paths.
- A mixed stateful/stateless block proof verifies through the C ABI in Bitcoin Core.
- `cargo test --all-targets` passes remotely.
- `nix build .` produces the CLI, static library, and C header.
- Bitcoin Core's targeted C++ tests pass.
- Missing, corrupted, and duplicate block proof carriers are rejected.
- The valid near-limit block is accepted by two disconnected nodes.
- All 64 key spends use one-element, 64-byte transaction witnesses.
- A normal script-path spend is accepted with a 65-byte control block containing the PQ sibling.

## Prototype limitations

- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The coinbase `OP_RETURN` proof carrier is not a proposed final encoding and pays base weight.
- The proof uses canonical Rust `bincode`, not a stable consensus format.
- Only a direct SHRINCS PQ leaf is proved for key spends. Hidden PQ paths and an additional ordinary script root are rejected.
- The output-even-Y requirement is handled by key grinding, not a wallet API.
- The 100-bit `Slim` profile needs explicit security review before consensus use.
- Prover memory prevents realistic block-scale batches of stateless signatures.
- The proof still has linear public tweak and trace-metadata components.
- Mempool, mining-template, fee, relay, and incremental-proof integration are absent. Tests construct blocks directly.
- The Flockroot script path does not support an annex in this prototype.
- The SHRINCS internal hash width remains 16 bytes, as requested for this feasibility experiment.

## Reproduction

Rust:

```sh
nix build .
./result/bin/flockroot prove-block --authorizations authorizations.json --output proof.bin
./result/bin/flockroot verify-block --authorizations authorizations.json --proof proof.bin
```

Bitcoin Core is in `/home/user/bitcoin/flock`. Configure it with `FLOCKROOT_ROOT` pointing to the Rust Nix result. The end-to-end test is `test/functional/feature_flockroot.py`.
