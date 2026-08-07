# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key spend and a mandatory companion SHRINCS authorization. The transaction witness is exactly a Taproot-style 64- or 65-byte EC signature. SHRINCS public keys, signatures, internal EC keys, and Taproot tweaks do not appear in transaction witnesses or as per-spend public block data. One aggregate block object proves all companion PQ authorizations and hidden Taproot openings.

The prototype now proves the secp256k1 opening relation with native Flock circuit tables. A regtest block containing one stateless SHRINCS authorization, one ordinary 64-byte key-spend witness, and one ordinary script-path spend was accepted independently by two Bitcoin Core nodes. Missing and corrupted proofs were rejected.

The construction works, and proof size grows slowly with additional openings. A dedicated `u64` multiplication relation reduces one-opening proving time, but its generic element-table representation is still not block-scale: one EC opening uses 3.1 GiB of prover memory, four use 11.4 GiB, and eight exceed the available memory. A practical implementation needs a specialized exponentiation GKR or a sound lookup/bus protocol in Flock.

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

The prototype grinds the internal key until `Q` has even Y. This lets native validation and the Flock verifier lift `x(Q)` to the same output point.

Hidden openings are committed into an ordered binary SHA-256 tree:

```
C_i = SHA256("FLKRLEAF" || x(P_i) || u_i)
C_parent = SHA256("FLKRBRCH" || C_left || C_right)
```

Both inputs to these hashes are 32 bytes, so each preimage is 72 bytes. Unused leaves use zero for both `x(P)` and `u`. The block proof contains one 32-byte root `C` for the whole batch.

Two Flock proofs are linked through `C`:

- The SHRINCS proof shows that each hidden `(P_i, u_i)` opens position `i` in `C`, that `u_i` is the Taproot tweak of `P_i` and a hidden SHRINCS key, and that the SHRINCS signature is valid.
- The native secp256k1 proof shows `Q_i = P_i + u_i * G` for every public output key `Q_i`, and that the same hidden `(P_i, u_i)` values form `C`.

Collision resistance of the opening tree binds the witnesses used by the two proofs. No `P_i`, `u_i`, or SHRINCS value is public per spend.

The current single-SHRINCS PQ leaf is:

```
K = H_FlockrootPQLeaf(version_0 || shrincs_public_key)
```

For a key spend:

1. Native script validation verifies the BIP340 signature against `x(Q)` using the BIP341 key-path digest (`ext_flag = 0`).
2. The native Flock circuit proves `Q = P + u*G` for hidden `P` and `u` and commits them into the shared opening root.
3. The SHRINCS Flock relation proves `u = H_TapTweak(x(P) || K)` for the same hidden opening and a hidden SHRINCS public key.
4. The same relation proves a valid stateful or stateless SHRINCS signature over the transaction digest.

An ordinary script tree is combined with the PQ root as a normal depth-1 TapBranch. A script-path control block therefore contains the internal key and the PQ root as one sibling:

```
<script and inputs> <leaf_version || internal_key || pq_root>
```

No PQ proof is required for a script-path spend. Proving a key spend from an output that also has an ordinary script tree is not implemented yet; that requires proving the hidden sorted TapBranch inside Flock.

## Native secp256k1 circuit

The Flock `circuits` branch has heterogeneous R1CS tables, but it does not contain a secp256k1 field or integer-multiplication table. The prototype adds exact relations for:

- 64-by-64-bit multiplication with a 128-bit result, using multiplicative-group exponentiation in `GF(2^128)`;
- addition with carry and subtraction with borrow;
- bit decomposition, equality, selection, packing, and byte-order conversion;
- SHA-256 compression in the same heterogeneous circuit.

Field elements use four little-endian `u64` limbs. Arithmetic is reduced modulo the secp256k1 field prime. The circuit uses complete Renes-Costello-Batina homogeneous projective addition for the `a = 0`, `b = 7` curve and 32 fixed-base windows of 8 bits each.

For every opening, the circuit checks:

- `P` and `Q` are finite points on secp256k1 with even Y;
- `u < n`, where `n` is the group order;
- `P + u*G = Q`;
- `SHA256("FLKRLEAF" || x(P) || u)` is the corresponding opening-tree leaf;
- all opening leaves recompute the one public opening root.

Only `x(Q)` and the shared opening root are public EC inputs. `P`, `u`, both Y coordinates, intermediate points, and the opening paths remain private.

Cheap relations are packed 16 logical operations per physical Flock row. For `x * y = lo + 2^64 * hi`, the multiplication table proves `g^(x*y) = g^(lo + 2^64*hi)`, where `g` generates `GF(2^128)*`. A low-bit constraint removes the ambiguity modulo the group's order. The exponentiation is represented as a generic 966-column element table, padded to 1,024 columns. One opening invokes 2,436 such multiplications, which dominates proving time and memory.

## Proof placement

Every Flockroot key-spend transaction has one witness element:

```
<64-byte BIP340 signature>
```

The SHRINCS and EC Flock proofs are serialized as one block object and carried once in a coinbase output:

```
OP_RETURN <"FLOCKRT\0" || version_u8 || proof>
```

Missing, corrupted, duplicate, unsupported-version, oversized, or unneeded coinbase proof carriers are rejected.

An `OP_RETURN` output pays base weight, so this is deliberately only a softfork-compatible prototype transport. A deployable Flock section needs a versioned consensus serialization and a decision about weight treatment.

## SHRINCS relation

The Rust code independently implements SHRINCS verification and translates it into SHA-256 compression traces. It supports:

- the stateful WOTS+C and FXMSS path;
- the 5,776-byte stateless FORS, WOTS-TW, XMSS, and hypertree path;
- a mixed batch containing either path;
- a hidden 48-byte SHRINCS public key;
- the PQ leaf hash and TapTweak binding;
- private ordered Merkle paths binding each hidden internal key and tweak to the shared opening root.

The SHRINCS proof consists of Flock's SHA-256 compression R1CS, byte bridge constraints, a wiring sumcheck binding the compressions into the SHRINCS hash graph, and one batched PCS opening. It is one proof for the batch, not a concatenation of per-signature proofs.

The Rust library exports `prove_block` and `verify_block`, a CLI, and this C ABI used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Measurements

Compilation and measurements ran through Nix on `large`, a 16-vCPU AMD EPYC Rome server with 30 GiB RAM. The Rust build uses `-C target-cpu=native`; without it, Flock uses a much slower software path for binary-field multiplication.

### Native EC opening scaling

These measurements isolate the Flock proof of `Q_i = P_i + u_i*G` and the shared opening tree. `Build` is circuit construction. `Verify` is low-level proof verification with the circuit already available.

| Openings | Build | Encoded proof | Prove | Verify | Peak RSS |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.845 s | 355,115 bytes | 9.048 s | 0.092 s | 3,171 MiB |
| 2 | 3.596 s | 372,595 bytes | 17.783 s | 0.181 s | 5,970 MiB |
| 4 | 7.156 s | 396,475 bytes | 37.501 s | 0.349 s | 11,655 MiB |
| 8 | completed | OOM | OOM after 86.6 s | - | >19,500 MiB |

Proof aggregation is working: four openings add only 41,360 bytes to the one-opening proof. Arithmetic work and memory remain approximately linear, however. The eight-opening run built a circuit with 19,488 multiplication rows and was killed during proving.

The previous optimized Boolean multiplier produced a 311,731-byte one-opening proof in 11.005 seconds and used 1,803 MiB. The element relation reduces proving time by 17.8%, but increases proof size by 13.9% and peak memory by 75.9%. This experiment shows that avoiding the Boolean multiplier is useful, but materializing every exponentiation step as an element-table column is not.

The registered `Fast` PCS profile already minimizes prover work. The next useful change is a specialized batched exponentiation GKR that reduces to claims on the committed operand and result bits, or a sound lookup/bus for smaller-limb products. Flock's current public tree contains neither primitive. This requires integration with the common PCS and circuit-wiring argument; a detached proof would not bind the multiplication operands to the rest of the secp256k1 circuit.

### Full proof and regtest

The final Bitcoin regtest uses one stateless authorization and one script-path spend:

| Item | Result |
|---|---:|
| Aggregate block proof | 531,983 bytes |
| Native EC-opening component | 356,460 bytes |
| SHRINCS component | 175,522 bytes |
| SHRINCS SHA-256 compressions | 1,538 |
| Unpadded workload block | 532,500 bytes / 2,129,475 WU |
| Near-limit block | 981,340 bytes / 3,924,835 WU |
| Prove, including CLI setup | 11.195 s |
| Core validation, warm node | 0.256 s |
| Core validation, fresh node | 2.464 s |
| Block hash | `29e53d159957ab4ad5551812905c8e78c6c32f76ae1fa07df75b7325b7eefa95` |

A separately timed CLI run produced the same 531,983-byte proof in 10.95 seconds with 3,242,884 KiB peak RSS. The proof contains a 356,354-byte inner EC proof and 73-byte EC commitment. The SHRINCS component contains 124 bytes of metadata and a 170,512-byte PCS opening.

### SHRINCS scaling

These earlier measurements isolate generic public-key Flock proofs over repeated valid stateless test vectors. They do not include the EC-opening proof.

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

SHRINCS proof size also grows slowly, while prover time and memory grow approximately linearly with the padded circuit.

### Previous Binius baseline

Before the native gadget, the same hidden relation used a linked Binius64 proof. For 16 EC openings it produced a 749,328-byte EC proof, took 13.425 seconds to prove and 8.272 seconds to verify, and used 4,882 MiB peak RSS. That backend was faster per opening but too large: the mixed 16-spend block proof was 948,068 bytes. It has been removed from the current implementation.

### Remaining linear data

The public Taproot tweak array has been removed. The block object contains one 32-byte opening root regardless of batch size. It still contains SHRINCS trace-shape metadata:

- 31 bytes per stateful signature;
- 116 bytes per stateless signature.

The metadata makes private, data-dependent WOTS chain lengths and Merkle directions reproducible to the verifier. Removing it requires a fixed-shape circuit with private selectors.

## Exact witnesses

The final key spend has one 64-byte element:

```
1c9fdbc2df4fbf2567bf9afd84edc21789f844434bb1645fcf2337cb2fa6c3ace4dab4c7a1cf2436d4d855e9d379b6f8d2d49a76125de299aa3281a572d1cff4
```

The script-path test has two elements of 1 and 65 bytes:

```
51
c0e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13f1510c7296b9361c3755802a13ff188ef017be229377f6fd8a3fb8306d95e22f
```

The 65-byte control block is `0xc0 || internal_key || pq_root`.

## Regtest artifacts

The element-multiplier artifacts are retained on `large`:

```
/tmp/flockroot-element-artifacts
```

Important identifiers:

```
address:       bcrt1z33efsv8vz5t5wehyg3ltwdsstw0ud2v66u8rmjfgrfq3wpegrpfsrpgaun
scriptPubKey:  52208c729830ec15174766e4447eb736105b9fc6a99ad70e3dc9281a411707281853
funding txid:  bb4c6bc76e9054920e9c835264d85dae0442d4e330cc60d6c96fcf6e3af6b3c5
key spend:    8eca5169115313b5f9cbb10e7f7d682cac3a6c4a1a84fc2489e7181b708a4e04
script spend: a6366f532e08b42bb9f876fa749ce6ef6d231f442d517356581a438c67acff80
```

The directory contains deterministic EC and SHRINCS private keys, the funding transaction, all spending transactions, the serialized proof, the full block, and metrics. The keys are test-only.

## Validation performed

- Exact `u64` multiplication, field arithmetic, complete point addition, fixed-base multiplication, and opening-tree tests pass remotely.
- Rust stateful and stateless verification match Python reference vectors.
- Altered stateful and stateless signatures are rejected.
- The native Flock proof rejects a changed output key or opening root.
- The combined native-EC and SHRINCS proof verifies through the C ABI in Bitcoin Core.
- `nix build .` builds the CLI, static library, C header, and ordinary release tests.
- Bitcoin Core's targeted sigop-count tests pass.
- Missing and corrupted block proofs are rejected.
- The valid 3,924,835-WU block is accepted independently by two disconnected nodes.
- The key spend uses a one-element, 64-byte transaction witness.
- A normal script-path spend is accepted with a 65-byte control block containing the PQ sibling.

One unrelated upstream `flock-core` debug test fails on the unmodified `circuits` base because its debug assertion rejects deliberately dirty dead witness data before the test reaches its intended check. The focused core tests used by the subgate changes pass.

## Prototype limitations

- The generic element-table exponentiation used by native secp256k1 multiplication is not block-scale. Proving time and memory are approximately linear in the number of openings, and eight openings OOM on a 30-GiB server.
- A block-scale multiplier needs a specialized exponentiation GKR or a sound lookup/bus integrated with Flock's PCS and circuit wiring.
- EC and SHRINCS are two Flock proofs linked by one SHA-256 opening root, not one unified circuit. Their composition needs formal review.
- Verifier circuit construction is currently repeated for every block and dominates measured validation time.
- There is no deployment mechanism. Witness v2 is treated as active wherever Taproot is active.
- The coinbase `OP_RETURN` proof carrier is not a proposed final encoding and pays base weight.
- The proof uses Rust `bincode`, not a stable consensus format.
- Only a direct SHRINCS PQ leaf is proved for key spends. Hidden PQ paths and an additional ordinary script root are rejected.
- The output-even-Y requirement is handled by key grinding, not a wallet API.
- The 100-bit `Slim` profile needs explicit security review before consensus use.
- Prover memory also prevents realistic block-scale batches of stateless SHRINCS signatures.
- The proof still has linear SHRINCS trace metadata, although per-spend public tweaks have been removed.
- Mempool, mining-template, fee, relay, and incremental-proof integration are absent. Tests construct blocks directly.
- The Flockroot script path does not support an annex in this prototype.
- The SHRINCS internal hash width remains 16 bytes, as requested for this feasibility experiment.
- The Nix flake points to the sibling Flock fork at `/home/user/flock-secp`; this is suitable for the local experiment, not for distribution.

## Reproduction

Rust:

```sh
nix build .
./result/bin/flockroot prove-block --authorizations authorizations.json --output proof.bin
./result/bin/flockroot verify-block --authorizations authorizations.json --proof proof.bin
./result/bin/flockroot bench-ec-openings --count 1
```

Bitcoin Core is in `/home/user/bitcoin/flock`. Configure it with `FLOCKROOT_ROOT` pointing to the Rust Nix result. The end-to-end test is `test/functional/feature_flockroot.py`; use `--flockroot-spends=1` for the native-gadget sanity run.
