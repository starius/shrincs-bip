# Flockroot prototype report

Flockroot is an experimental SegWit construction with a normal Schnorr key
spend and a mandatory companion SHRINCS authorization. The transaction witness
is exactly a Taproot-style 64- or 65-byte EC signature. SHRINCS public keys,
signatures, internal EC keys, and Taproot tweaks do not appear in transaction
witnesses or as per-spend public block data. One block proof covers all PQ
authorizations and hidden Taproot openings.

The current implementation puts EC arithmetic and SHRINCS SHA-256 traces in
one heterogeneous Flock circuit. They have one witness commitment and one PCS
opening. A regtest block containing 16 key-path spends, one ordinary script-path
spend, 15 stateful SHRINCS authorizations, and one stateless authorization was
accepted independently by two disconnected Bitcoin Core nodes. Missing,
corrupted, and duplicate proofs were rejected.

The experiment establishes that the construction works and that proof size is
sublinear in the number of spends. It does not establish block-scale proving:
the 16-opening prover takes about 70 seconds and 18 GiB peak RSS. EC field and
point arithmetic remain linear in the number of openings.

## Construction

Let:

- `P` be an even-Y Taproot internal EC key;
- `K` be the root of the mandatory PQ tree;
- `S` be an optional ordinary tapscript tree root;
- `T = K` when there is no ordinary script tree;
- `T = H_TapBranch(sort(K, S))` otherwise.

The output uses the standard Taproot tweak:

```text
u = H_TapTweak(x(P) || T)
Q = P + u*G
scriptPubKey = OP_2 <x(Q)>
```

The prototype grinds the internal key until `Q` has even Y. This lets native
validation and the Flock verifier lift `x(Q)` to the same output point.

The current single-SHRINCS PQ leaf is:

```text
K = H_Flockroot/PQLeaf(version_0 || shrincs_public_key)
```

Hidden EC openings are committed into an ordered binary SHA-256 tree:

```text
C_i = SHA256("FLKRLEAF" || x(P_i) || u_i)
C_parent = SHA256("FLKRBRCH" || C_left || C_right)
```

Unused leaves contain zero for both `x(P)` and `u`. The proof contains one
32-byte opening root `C` for the complete batch. Both the EC relation and the
SHRINCS hash graph recompute `C`, binding them to the same hidden openings under
SHA-256 collision resistance.

For a key spend:

1. Native script validation verifies the BIP340 signature against `x(Q)` with
   the BIP341 key-path digest (`ext_flag = 0`).
2. The Flock circuit proves `Q = P + u*G` for hidden `P` and `u`.
3. The same circuit proves `u = H_TapTweak(x(P) || K)` for a hidden SHRINCS
   public key.
4. The same circuit proves a valid stateful or stateless SHRINCS signature over
   the transaction digest.
5. Both sides recompute the public opening root from the same-position hidden
   `(x(P), u)` values.

The implemented key-spend proof accepts only the direct SHRINCS leaf: hidden
PQ paths and an additional ordinary script root are rejected. An ordinary
script tree is nevertheless supported for script-path spending by combining
its root with the PQ root as a normal depth-1 TapBranch. Its control block
contains the internal key and PQ root as one sibling:

```text
<script and inputs> <leaf_version || internal_key || pq_root>
```

No PQ proof is required for this script-path spend.

## One Flock circuit and PCS opening

The block proof contains:

```text
Boolean relation proof
element relation proof
circuit wiring proof
batched u64 multiplication GKR
batched fixed-table lookup GKR
one jagged Ligerito PCS opening
```

The Boolean and element tables, SHRINCS SHA-256 rows, byte bridges, EC rows,
wiring claims, and both GKR terminal claims all refer to one union witness
polynomial. The Fiat-Shamir transcript commits to the public statements,
circuit layout, fixed tables, active-row masks, relation proofs, wiring proof,
and GKR messages before the gamma-batched PCS opening.

This replaced the earlier composition of one EC proof and one SHRINCS proof
linked only by `C`. For one stateful authorization, the old two-PCS object was
546,210 bytes. The one-PCS object is 257,351 bytes.

## Native secp256k1 protocol

Field elements use four little-endian `u64` limbs. The circuit enforces:

- exact addition with carry and subtraction with borrow;
- bit decomposition, equality, selection, packing, and byte-order conversion;
- reduction modulo the secp256k1 field prime;
- complete Renes-Costello-Batina homogeneous projective addition for
  `a = 0, b = 7`;
- finite even-Y `P` and `Q` points;
- `u < n`, where `n` is the group order;
- `P + u*G = Q`.

Cheap relations pack 16 logical operations into one physical Flock row.

### Batched exact multiplication GKR

For every `u64` product,

```text
x*y = lo + 2^64*hi
```

the protocol proves in the multiplicative group of `GF(2^128)` that:

```text
g^(x*y) = g^lo * (g^(2^64))^hi
```

The group has order `2^128 - 1`. The extra constraint
`lo[0] = x[0]*y[0]` distinguishes the only ambiguous supported representatives,
zero and `2^128 - 1`.

The first implementation materialized the 64 square-and-multiply layers as a
966-column committed table. The replacement `exp_gkr` batches every limb
product from every EC opening. Its 64 internal layers are prover messages; only
operand bits and four terminal exponentiation values are committed. The GKR
reduces its terminal claims to the same PCS opening used by circuit wiring.

### Batched fixed-base lookup GKR

Fixed-base scalar multiplication uses 24 windows of 11 bits. The 256-bit scalar
is padded to 264 bits, and the high eight bits are wired to zero. Each window
selects one of 2,048 public affine secp256k1 points.

`fixed_lookup_gkr` batches all 24 windows from all openings. Selector bits and
the eight selected coordinate limbs are committed; internal multiplexer layers
are GKR messages. The verifier reconstructs the fixed table, whose digest is
bound into the transcript. Terminal selector and output claims use the common
PCS opening.

The 11-bit layout needs 1,972 exact limb products per EC opening. The preceding
8-bit layout needed 2,436. The 11-bit choice also keeps one opening below the
2,048-row PCS boundary.

### SHA-256 byte bridge

Flock's SHA-256 table exposes packed field words, while SHRINCS needs byte-level
links between compression inputs and outputs. The added bridge exposes, for
each compression:

```text
64 message bytes || 32 H_in bytes || 32 H_out bytes
```

Application equality and constant constraints become normal circuit wires.
This binds the complete stateful or stateless SHRINCS hash graph to the same
witness commitment as EC arithmetic.

The bridge uses batch-major witness layout and therefore needs a batch-major
lincheck stripe. Using the generic row-major stripe produced a proof that the
verifier correctly rejected. The verifier rebuilds circuit topology from
private placeholder values; those values are discarded, while row counts,
wiring, public constants, and the circuit digest are retained.

Large SHRINCS graphs also exposed quadratic construction in the wiring
union-find. `NativeGraph::connect` now joins components by size. This does not
change the circuit or proof transcript; it bounds root-walk depth while the
same equalities are assembled.

Implementation details and proof obligations for the Flock changes are also
recorded in `/home/user/flock-secp/docs/native-secp256k1.md`.

## SHRINCS relation

The Rust code independently verifies SHRINCS and translates verification into
SHA-256 compression traces. It supports:

- the stateful WOTS+C and FXMSS path;
- the 5,776-byte stateless FORS, WOTS-TW, XMSS, and hypertree path;
- a mixed batch containing either path;
- a hidden 48-byte SHRINCS public key;
- the PQ leaf and TapTweak binding;
- private ordered opening paths for hidden internal keys and tweaks.

The 16-spend regtest has 5,566 SHA-256 compressions. Its public trace-shape
metadata is 589 bytes: 31 bytes for each of 15 stateful signatures and 124
bytes for the stateless signature. Removing this linear metadata requires a
fixed-shape circuit with private selectors.

The Rust library exports `prove_block` and `verify_block`, a CLI, and this C ABI
used by Bitcoin Core:

```c
bool flockroot_verify_block(const uint8_t* statements,
                            size_t statements_len,
                            const uint8_t* proof,
                            size_t proof_len);
```

## Proof placement

Every Flockroot key-spend transaction has one witness element:

```text
<64-byte BIP340 signature>
```

The aggregate proof is carried once in a coinbase output:

```text
OP_RETURN <"FLOCKRT\0" || carrier_version_u8 || proof>
```

Missing, corrupted, duplicate, unsupported-version, oversized, or unneeded
proof carriers are rejected. `OP_RETURN` pays base weight, so this is only a
softfork-compatible prototype transport. A deployable Flock section needs a
versioned consensus serialization and a decision about weight treatment.

## Measurements

Compilation and measurements ran through Nix on `large`, a 16-vCPU AMD EPYC
Rome server with 30 GiB RAM. Rust uses `-C target-cpu=native`; without it Flock
falls back to much slower software binary-field multiplication.

### EC-only scaling

These runs isolate `Q_i = P_i + u_i*G` and the opening tree after exponentiation
GKR, fixed-table GKR, and 11-bit windows:

| Openings | Proof | Prove | Verify | Peak RSS |
|---:|---:|---:|---:|---:|
| 1 | 386,396 bytes | 4.093 s | 0.661 s | 1,163,744 KiB |
| 2 | 414,084 bytes | 7.377 s | 1.255 s | 2,144,488 KiB |
| 4 | 437,188 bytes | 15.077 s | 2.236 s | 4,134,536 KiB |
| 8 | 459,644 bytes | 32.167 s | 4.557 s | 8,065,612 KiB |

Proof aggregation works, but arithmetic and memory remain approximately linear.
The old generic exponentiation table exceeded 19.5 GiB and was killed at eight
openings.

### Combined proof

| Workload | Proof | Prove | Verify | Peak RSS |
|---|---:|---:|---:|---:|
| 1 stateful authorization | 257,351 bytes | 4.418 s | 0.837 s | not recorded |
| 15 stateful + 1 stateless | 334,557 bytes | 70.38 s | see Core below | 18,272,512 KiB |

The 16-spend proof was reproduced byte-for-byte in the functional and timed
runs. Its SHA-256 digest is:

```text
0147347e02a103deddc8e444bd4de2db9ffc58aefb24d9e493e934579c220b29
```

Proof breakdown for that run:

| Component | Bytes |
|---|---:|
| version and compression count | 5 |
| metadata | 589 |
| opening root | 32 |
| commitment | 73 |
| Boolean PIOP | 4,409 |
| element PIOP | 1,201 |
| circuit wiring | 21,304 |
| `u64` multiplication GKR | 87,048 |
| fixed lookup GKR | 8,672 |
| common PCS opening | 211,224 |
| total | 334,557 |

The common PCS opening includes 4,120 bytes of ring-switch data and a 204,456
byte Ligerito proof.

### Bitcoin regtest

| Item | Result |
|---|---:|
| Key-path spends | 16 |
| Stateful / stateless SHRINCS | 15 / 1 |
| Ordinary script-path spends | 1 |
| Aggregate proof | 334,557 bytes |
| SHRINCS SHA-256 compressions | 5,566 |
| Unpadded workload block | 337,009 bytes / 1,344,451 WU |
| Near-limit block | 986,224 bytes / 3,941,311 WU |
| Prove, including CLI setup | 72.515 s |
| Independent timed prove | 70.38 s |
| Core validation, node 0 | 10.412 s |
| Core validation, node 1 | 10.822 s |
| Block hash | `1e09b384fa98dab133268ae103484db5f3743ef0ae405e1f468b76987e49b5ff` |

The validation times include rebuilding the verifier topology and checking the
complete near-limit block. Verifier topology is not cached in Bitcoin Core.

## Regtest artifacts

The final artifacts are retained on `large`:

```text
/tmp/flockroot-gkr-artifacts
```

Important identifiers:

```text
address:       bcrt1zu083l0vpwm5tk0r8d0qd58q7c4mv8epad9qtzdhpw83tz6xvss3qy9rrmp
scriptPubKey:  5220e3cf1fbd8176e8bb3c676bc0da1c1ec576c3e43d6940b136e171e2b168cc8422
funding txid:  547eb97c41383ac579452dc6c08f47a44b1a3359f0c73a314088ba5701fb6a0e
first spend:   b1a7315a77e5ad97bc1fb3051dec33fba727e0acf96bf70afd2b6714cbebeade
script spend:  fcfbb81b8b489317adb5349b894fe3ccf630bb97fcffabc001fe7d79de8c08be
```

The first key-path witness is one 64-byte element:

```text
c8115c81d4f67456b82352b685fc58cc382e52bc86949b8f3b0f348f0beeb3d74e0cea469590da8a6b66f607179cae33e31c16a05cb5181568869cdeaa4a649b
```

The script-path witness has elements of 1 and 65 bytes:

```text
51
c06d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a003644f61ef4f05d56d7db63eafd2c43b9cb0963052a0c9f55807fd6eced4277cb
```

The directory contains all EC and SHRINCS private keys, the 48-byte SHRINCS
public key, funding and spending transactions, authorization input, serialized
proof, full block, and metrics. The keys are deterministic and test-only.

## Flock changes made for this experiment

The relevant commits in `/home/user/flock-secp` are:

| Commit | Change |
|---|---|
| `a5cc4cd` | Batched exact `u64` exponentiation GKR |
| `45b15d5` | Bind exponentiation terminal claims to union PCS |
| `cc7abfc` | Batched fixed-table selection GKR |
| `68c94e3` | Bind lookup terminal claims to union PCS |
| `b308826` | Replace secp Boolean window muxes with lookup GKR |
| `f0494c2` | Change fixed-base multiplication to 11-bit windows |
| `f86694e` | Add byte-wired SHA-256 bridge |
| `a32b0c6` | Combine EC and SHA bridge verification in one circuit |
| `7515ce8` | Cover circuits with no SHA bridge |
| `72b2b44` | Balance wiring unions for large hash graphs |

The companion integration commits in this repository are:

| Commit | Change |
|---|---|
| `ac26b01` | Use multiplication GKR for EC openings |
| `be9a898` | Use fixed lookup GKR for secp windows |
| `eeb285f` | Merge EC and SHRINCS into one PCS opening |
| `0b2a0b2` | Retain the old separate-proof path as an explicit baseline |

## Security obligations introduced by the Flock changes

Formal work must justify at least:

1. The multiplicative-group identity plus the low-bit constraint is an exact
   proof of each admitted 64-by-64-bit integer product.
2. The exponentiation GKR sumchecks, active-row mask, and terminal evaluations
   bind every multiplication to its committed operands and result.
3. The lookup GKR binds committed selector bits and coordinates to the
   transcript-bound fixed secp256k1 table.
4. Circuit wiring binds scalar bits to selectors, selected points to point
   addition, and multiplier inputs and outputs to field arithmetic.
5. The SHA bridge and byte wiring bind the complete SHRINCS hash graph to the
   same witness commitment.
6. Transcript domain separators and ordering prevent changing layouts, tables,
   row counts, circuits, or public statements after challenges are sampled.
7. The gamma-batched jagged PCS opening is sound for all relation, wiring, and
   GKR terminal claims together.
8. The opening-tree composition binds the EC and SHRINCS views of `(x(P), u)`
   under the assumed SHA-256 properties.

These are implementation-oriented proof obligations, not a formal proof.

## Validation performed

- The full non-ignored Flock workspace test suite passes remotely.
- Exact word operations, secp256k1 field arithmetic, complete point addition,
  scalar boundaries, opening trees, SHA bridges, and verifier reconstruction
  pass focused tests.
- Changed multiplication-GKR terminal values and internal layers are rejected.
- A changed fixed-lookup GKR layer is rejected.
- The combined proof rejects changes to its opening root, PCS commitment, and
  lookup transcript.
- Stateful and stateless Rust verification matches Python reference vectors;
  altered signatures are rejected.
- `nix build .` builds the CLI, static library, C header, and ordinary release
  tests.
- Missing, corrupted, and duplicate block proof carriers are rejected.
- The valid 3,941,311-WU block is accepted by two disconnected nodes.
- The key spend retains a one-element 64-byte transaction witness.
- A normal script-path spend remains valid with a 65-byte control block that
  carries the PQ sibling.

## Obstacles found

- The original generic committed exponentiation trace was smaller in proof
  bytes for one opening but exhausted memory at eight openings.
- A detached GKR would not bind operands to EC circuit cells. Both new GKRs had
  to reduce terminal claims to Flock's existing union PCS opening.
- Boolean fixed-table muxes dominated the next version. A batched public-table
  GKR and 11-bit windows reduced rows, time, memory, and proof size.
- EC and SHRINCS initially had separate PCS openings. The byte bridge was
  needed before the SHRINCS graph could join the heterogeneous circuit.
- A row-major lincheck stripe for a batch-major bridge was rejected during
  combined verification. The bridge now supplies the correct layout-specific
  stripe.
- Large byte graphs exposed quadratic union-find behavior in circuit wiring.
  Joining components by size removed the construction bottleneck.
- An initial Bitcoin rebuild mixed a Nix dynamic loader with system SQLite and
  `libstdc++`, causing an early startup segfault. Rebuilding completely inside
  `nix-shell` produced a consistent Nix RPATH and fixed it.

## Prototype limitations

- Prover time and memory remain approximately linear in EC openings. Sixteen
  openings need about 70 seconds and 18 GiB; this is not suitable for miners
  rebuilding block templates continuously.
- The remaining EC cost is non-native secp256k1 field and point arithmetic.
- Verifier topology is reconstructed for every block and is not cached.
- There is no deployment mechanism. Witness v2 is active wherever Taproot is
  active in the prototype.
- The coinbase `OP_RETURN` carrier is not a final encoding and pays base weight.
- The proof uses Rust `bincode`, not a stable consensus serialization.
- Only a direct SHRINCS PQ leaf is proved for key spends. Hidden PQ paths and an
  additional ordinary script root are rejected.
- Output even-Y is handled by key grinding, not a wallet API.
- The 100-bit `Slim` profile needs explicit security review before consensus
  use.
- Large batches of stateless SHRINCS signatures still have linear prover memory.
- Mempool, relay, fee, mining-template, and incremental-proof integration are
  absent; tests construct blocks directly.
- The script path does not support an annex in this prototype.
- SHRINCS internal hashes remain 16 bytes for this feasibility experiment.
- The Nix flake points to the sibling Flock fork at `/home/user/flock-secp` and
  is not suitable for distribution as written.

## Reproduction

Rust:

```sh
nix build .
./result/bin/flockroot prove-block --authorizations authorizations.json --output proof.bin
./result/bin/flockroot verify-block --authorizations authorizations.json --proof proof.bin
./result/bin/flockroot inspect-block --proof proof.bin
./result/bin/flockroot bench-ec-openings --count 8
```

Bitcoin Core is in `/home/user/bitcoin/flock`. Configure it with
`FLOCKROOT_ROOT` pointing to the Rust Nix result. The end-to-end workload is
`test/functional/feature_flockroot.py` with `--flockroot-spends=16`.
