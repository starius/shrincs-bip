# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The transaction witness is exactly a Taproot-style 64- or 65-byte EC signature. SHRINCS public keys, signatures, internal EC keys, and Taproot tweaks do not appear in transaction witnesses or as per-spend public block data. One aggregate block object proves all companion PQ authorizations and the hidden Taproot openings.

The prototype works end to end for both SHRINCS paths. A regtest block containing 15 stateful authorizations, one stateless authorization, and one ordinary script-path spend was accepted independently by two nodes.

The private-opening construction works, but the available secp256k1 proof backend is not block-scale. The mixed 16-spend block proof is 948,068 bytes and takes 14.7 seconds to prove and about 9 seconds to verify. It fills nearly the entire block by itself. The result validates the construction and rejects malformed proofs, but rules out this particular proof-system composition as a deployable implementation.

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

The prototype grinds the internal key until `Q` has even Y. This lets the block verifier lift `x(Q)` to the actual output point. It does not publish `u` or recover `P` natively.

```
C_i = SHA256(0x00 || x(P_i) || u_i)
```

The `C_i` values form an ordered binary Merkle tree. Internal nodes are `SHA256(0x01 || left || right)`, and unused leaves are `SHA256(0x02)`. The block publishes one 32-byte root `C` for the whole batch.

Two proofs are linked through `C`:

- Flock proves that each hidden `(P_i, u_i)` opens position `i` in `C`, that `u_i` is the Taproot tweak of `P_i` and a hidden SHRINCS key, and that the SHRINCS signature is valid.
- A Binius64 proof uses its existing secp256k1 arithmetic gadget to prove `Q_i = P_i + u_i * G` for every public output key `Q_i`, and that the same hidden `(P_i, u_i)` values form `C`.

Collision resistance of the opening tree binds the witnesses used by the two proof systems. This removes the previous 32-byte public tweak for every spend and replaces it with one root for the block.

The current single-SHRINCS PQ leaf is:

```
K = H_FlockrootPQLeaf(version_0 || shrincs_public_key)
```

For a key spend:

1. Native script validation verifies the BIP340 signature against `x(Q)` using the BIP341 key-path digest (`ext_flag = 0`).
2. The EC subproof proves `Q = P + u*G` for hidden `P` and `u` and commits them into the shared opening root.
3. Flock proves `u = H_TapTweak(x(P) || K)` for the same hidden opening and a hidden SHRINCS public key.
4. The same Flock relation proves a valid stateful or stateless SHRINCS signature over the transaction digest.

An ordinary script tree is combined with the PQ root as a normal depth-1 TapBranch. A script-path control block therefore contains the internal key and the PQ root as one sibling. The regtest script-path witness is:

```
<OP_TRUE script> <leaf_version || internal_key || pq_root>
```

No PQ proof is required for a script-path spend. Proving a key spend from an output that also has an ordinary script tree is not implemented yet; that requires proving the hidden sorted TapBranch inside Flock.

## Proof placement

Every Flockroot key-spend transaction still has one witness element:

```
<64-byte BIP340 signature>
```

The linked Flock and EC proofs are serialized as one aggregate block object and carried once in a coinbase output:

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
- the PQ leaf hash and TapTweak binding;
- private ordered Merkle paths binding each hidden internal key and tweak to the shared opening root.

The mixed 16-spend regtest relation uses 5,566 SHA-256 compressions. The exact count depends on stateful tree depth, data-dependent WOTS chains, and the depth of the batch opening tree.

The proof consists of:

- Flock's SHA-256 compression R1CS;
- byte bridge constraints exposing each compression's input state, message block, and output;
- a wiring sumcheck binding those bytes into the SHRINCS hash graph;
- one shared commitment, zerocheck, lincheck, wiring proof, and PCS opening for the batch.

This is one batched Flock proof, not a concatenation of per-signature proofs. The separate Binius proof batches all secp256k1 opening relations in one circuit. Both proofs share one public opening root.

The Rust library exports `prove_block` and `verify_block`, a CLI, and this C ABI used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Measurements

Compilation and measurements ran through Nix on `large`, a 16-vCPU AMD EPYC Rome server with 30 GiB RAM. The Rust build uses `-C target-cpu=native`; without it, Flock uses a much slower software path for binary-field multiplication.

### Private-opening mixed regtest

The workload has 16 key spends (15 stateful and one stateless) and one script-path spend.

| Item | Result |
|---|---:|
| Aggregate block proof | 948,068 bytes |
| Coinbase carrier including header | 948,077 bytes |
| Binius EC-opening component | 749,369 bytes |
| Binius proof payload | 749,328 bytes |
| Shared opening root | 32 bytes |
| Flock SHRINCS component | 198,698 bytes |
| SHRINCS metadata | 589 bytes |
| SHA-256 compressions | 5,566 |
| Unpadded workload block | 950,520 bytes / 3,798,495 WU |
| Near-limit block | 982,580 bytes / 3,926,735 WU |
| Prove, including CLI overhead | 14.672 s |
| Core validation, node 0 | 8.952 s |
| Core validation, node 1 | 9.554 s |
| Block hash | `523cecd253c4907fe226b09629421bb3838ec4b750f0d0aca49a7348f04cb893` |

The private SHRINCS signatures represented by this proof total 14,806 bytes: 15 depth-4 stateful signatures at 602 bytes plus one 5,776-byte stateless signature.

### EC opening scaling

These measurements isolate the Binius proof of `Q_i = P_i + u_i*G` and the shared opening tree. Proof bytes exclude the separately serialized 32-byte root.

| Openings | Proof bytes | Prove seconds | Verify seconds | Peak RSS |
|---:|---:|---:|---:|---:|
| 1 | 565,744 | 0.989 | 0.631 | 467 MiB |
| 2 | 618,816 | 1.832 | 1.032 | 779 MiB |
| 4 | 656,336 | 3.436 | 2.152 | 1,379 MiB |
| 8 | 703,584 | 6.888 | 4.166 | 2,558 MiB |
| 16 | 749,328 | 13.425 | 8.272 | 4,882 MiB |
| 32 | 802,528 | 26.959 | 16.770 | 9,520 MiB |

Proof size grows slowly, but proving time, verification time, and memory grow approximately linearly. At 32 openings, the EC proof plus the roughly 200 kB Flock proof would already exceed the block weight limit before transactions are counted.

### Stateless scaling

These are generic public-key Flock proofs over repeated valid stateless test vectors. Repetition measures circuit and proof geometry; it is not a wallet usage pattern. These rows measure only the Flock SHRINCS proof and do not include the linked EC-opening proof.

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

### Remaining linear data

The public Taproot tweak array has been removed. The block object contains one 32-byte opening root regardless of batch size. It still contains trace-shape metadata:

- 31 bytes per stateful signature for trace-shape metadata;
- 116 bytes per stateless signature for trace-shape metadata.

The metadata makes private, data-dependent WOTS chain lengths and Merkle directions reproducible to the verifier. Removing it requires a fixed-shape circuit with private selectors.

The EC proof itself is not linear in serialized size, but its initial 565 kB and its linear prover/verifier work dominate the result.

### Backend experiments

Flock `main` is pinned at `879072249e52b8b9054bf0c6a034cec20f8f6fc7`. The unmerged `circuits` branch at `123d47520bc1e03703938dc8928c39a13cd6a733` was also tested.

It reduced the 64-stateless prove time from 12.5 to 10.6 seconds, with essentially unchanged proof size, but the 128-signature run still exhausted memory. Its integer-lane mode cannot be enabled by setting one parameter on the old single-table API; the witness must be compacted and proved through the branch's newer circuit interface. The prototype therefore remains on Flock `main`.

Flock `main` only exposes the Boolean SHA-256 R1CS used by this prototype. Its experimental multi-table branch does not provide the integer-multiplication relation needed by secp256k1. Adding an unconstrained EC calculation to Flock would be unsound.

The prototype therefore pins Binius64 at `a11abb9e64c96159c862e0775fa35dee630c2f09` and uses its constrained secp256k1 scalar-multiplication gadget as a linked subproof. This is a sound implementation of the intended hidden relation, but it is not literally a secp256k1 circuit inside the current Flock backend. A practical result needs either an efficient secp256k1 extension to Flock or a substantially smaller and faster linked proof system.

## Exact witnesses

The first key spend in the final block has one 64-byte element:

```
c8115c81d4f67456b82352b685fc58cc382e52bc86949b8f3b0f348f0beeb3d74e0cea469590da8a6b66f607179cae33e31c16a05cb5181568869cdeaa4a649b
```

The script-path test has two elements of 1 and 65 bytes:

```
51
c06d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a003644f61ef4f05d56d7db63eafd2c43b9cb0963052a0c9f55807fd6eced4277cb
```

The 65-byte control block is `0xc0 || internal_key || pq_root`.

## Regtest artifacts

Artifacts for the private-opening run are retained on `large`:

```
/tmp/flockroot-private-tweak-artifacts
```

Important identifiers:

```
address:       bcrt1zu083l0vpwm5tk0r8d0qd58q7c4mv8epad9qtzdhpw83tz6xvss3qy9rrmp
scriptPubKey:  5220e3cf1fbd8176e8bb3c676bc0da1c1ec576c3e43d6940b136e171e2b168cc8422
funding txid:  547eb97c41383ac579452dc6c08f47a44b1a3359f0c73a314088ba5701fb6a0e
```

The directory contains deterministic EC and SHRINCS private keys, the funding transaction, all spending transactions, the serialized proof, the full block, and metrics. The keys are test-only.

## Validation performed

- Rust stateful verification matches the existing Python reference vector.
- Rust stateless verification matches a newly generated Python reference vector.
- Altered stateful and stateless signatures are rejected.
- Standalone Flock proofs verify for both paths.
- The Binius EC proof rejects a changed output key or opening root.
- A linked mixed stateful/stateless block proof verifies through the C ABI in Bitcoin Core.
- `cargo test --all-targets` passes remotely.
- `nix build .` produces the CLI, static library, and C header.
- Bitcoin Core's targeted C++ tests pass.
- Missing, corrupted, and duplicate block proof carriers are rejected.
- The valid 3,926,735-WU block is accepted by two disconnected nodes.
- All 16 key spends use one-element, 64-byte transaction witnesses.
- A normal script-path spend is accepted with a 65-byte control block containing the PQ sibling.

## Prototype limitations

- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The coinbase `OP_RETURN` proof carrier is not a proposed final encoding and pays base weight.
- The proof uses canonical Rust `bincode`, not a stable consensus format.
- Only a direct SHRINCS PQ leaf is proved for key spends. Hidden PQ paths and an additional ordinary script root are rejected.
- The output-even-Y requirement is handled by key grinding, not a wallet API.
- The 100-bit `Slim` profile needs explicit security review before consensus use.
- Prover memory prevents realistic block-scale batches of stateless signatures.
- The available Binius secp256k1 proof is too large and slow: 16 openings consume 749 kB and about 8.3 seconds of verification before Flock verification.
- The construction uses linked Flock and Binius proofs rather than one proof system; their composition and the opening-root binding need formal review.
- The proof still has linear trace-metadata components, although the public tweak component is gone.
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
