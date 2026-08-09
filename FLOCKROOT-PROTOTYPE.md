# Flockroot explicit-tweak prototype

This report describes the active Flockroot prototype. A SegWit v2 key spend
uses an ordinary BIP-340 signature and publishes the 32-byte signed Taproot
tweak. A block-level Flock proof verifies the companion SHRINCS authorization
and the SHA-256 commitment path. Flock does no secp256k1 arithmetic and no
integer dot product in this version.

The two earlier constructions are preserved in
[`ALTERNATIVE-CONSTRUCTIONS.md`](ALTERNATIVE-CONSTRUCTIONS.md):

- secp256k1 arithmetic inside Flock;
- private tweaks with one exact scalar aggregate and a native EC batch check.

CISA is not part of the active prototype.

## Construction

Let:

- `P` be the even-Y internal EC point;
- `K` be a SHRINCS authorization leaf;
- `path` be zero or more TapBranch siblings;
- `T = TapTreeRoot(K, path)`;
- `u = H_TapTweak(x(P) || T)`;
- `Q_raw = P + u*G`.

The x-only output point is the even-Y representative of `Q_raw`:

```text
Q = Q_raw       if Q_raw has even Y
Q = -Q_raw      if Q_raw has odd Y
scriptPubKey = OP_2 <x(Q)>
```

The value published with the signature is:

```text
v = u       if Q_raw has even Y
v = n - u   if Q_raw has odd Y
```

The default-sighash key-spend witness payload is therefore:

```text
<BIP340_signature_64 || v_32>                 96 bytes
```

An explicit sighash byte produces:

```text
<BIP340_signature_64 || sighash_1 || v_32>    97 bytes
```

The EC signature is an unmodified BIP-340 signature under `Q`. Native
validation verifies it first. It then recovers the effective internal point:

```text
P_effective = Q - v*G
```

If `P_effective` has even Y, its x-coordinate is `x(P)` and the raw tweak is
`u = v`. If it has odd Y, its x-coordinate is still `x(P)` and the raw tweak
is `u = n - v`. These values become public inputs to the Flock verifier.

The SHRINCS leaf is:

```text
K = H_Flockroot/PQLeaf(version_0 || shrincs_public_key)
```

For every key spend, Flock proves:

1. The SHRINCS signature over the transaction sighash is valid.
2. The hidden SHRINCS public key hashes to `K`.
3. The hidden TapBranch path hashes `K` to `T`.
4. `H_TapTweak(x(P) || T)` is exactly the native-derived raw tweak `u`.

The PQ leaf can occur at any tree depth. Only one path-order byte per level is
public; sibling hashes stay private. The test varies the private path between
depth zero and depth four.

If Flock soundness fails, a key spend still needs a valid BIP-340 signature
under the on-chain output key `Q`. The EC security property does not depend on
the proof.

## Script spending

Script-path spending uses the regular Taproot commitment check. It reveals the
script, internal key, and every Merkle sibling in its control block. None of
that commitment validation is delegated to Flock.

The regtest workload includes a Flockroot script spend where the sibling in
the revealed control block is itself the parent of the hidden PQ leaf. This
checks that the PQ authorization leaf does not need to be a top-level sibling.

## Discounted proof transport

Exactly one Flockroot key spend carries the block proof as a second witness
element:

```text
[
  <BIP340_signature || signed_tweak>,
  <"FLOCKRT\0" || carrier_version_u8 || block_proof>
]
```

Other Flockroot key spends have only the 96-byte payload. The proof carrier is
added after transaction signing and is committed by the block witness root.
It contributes one weight unit per serialized byte instead of four.

For the 1,900-spend run:

```text
proof                         346,579 bytes
magic and carrier version           9 bytes
CompactSize witness framing          5 bytes
discounted proof contribution 346,593 WU
hypothetical base contribution 1,386,372 WU
```

This is prototype transport, not a complete relay or mining interface.

## Low-memory prover

Setting `FLOCKROOT_SPILL_DIR` enables the disk-backed prover. It:

1. Writes the PCS codeword and Merkle tree to temporary files after commit.
2. Generates the bit-packed `A` and `B` constraint vectors separately, so
   both full anonymous vectors are never constructed together in memory.
3. Spills `z`, `A`, `B`, and the lincheck vector, then maps them read-only for
   the remaining proof phases.
4. Folds the zerocheck `A` table and releases it before folding `B`, avoiding
   the previous `A`, `B`, `A_next`, and `B_next` peak.
5. Keeps the final equality claim factored instead of materializing its dense
   table.
6. Consumes or reloads the retained witness separately for the wiring and PCS
   phases, avoiding another 32 GiB in-memory copy at circuit `m = 38`.

On Linux the spill writer calls `sync_data` and `posix_fadvise(DONTNEED)` so
dirty spill pages can be reclaimed instead of silently consuming RAM through
the page cache. The temporary files are removed after a successful proof.

This changes only prover storage and evaluation order. It does not change the
proof encoding or verifier. The final 64- and 512-spend proofs are byte-for-byte
identical to those produced before the low-memory changes.

## Bitcoin Core prototype

Bitcoin Core is in `/home/user/bitcoin/flock`. Witness v2 with a 32-byte
program is treated as Flockroot wherever Taproot is active in the prototype.

During block connection, Core:

1. Collects every Flockroot key-spend statement.
2. Verifies the BIP-340 signature under the witness program.
3. Derives `(x(P), u)` from `(Q, v)` using native libsecp256k1 operations.
4. Requires exactly one discounted proof carrier when key spends are present.
5. Calls the Rust verifier once for the complete block.

Missing, changed, duplicate, oversized, and unsupported-version proof carriers
are rejected. Mutating either the BIP-340 signature or the explicit tweak is
also rejected.

## Regtest workload

The full-block regtest run contains:

- 9,500 Flockroot key spends from 9,500 distinct SegWit v2 addresses;
- 9,500 independent stateful SHRINCS authorizations;
- one Flockroot script-path spend;
- eight ordinary P2TR key-path spends;
- eight ordinary P2TR script-path spends.

Two disconnected nodes accepted the same block independently. It contains no
filler: the workload itself is 3,969,472 WU, or 99.24% of the consensus block
weight limit.

Every authorization uses a separate balanced depth-one FXMSS key and leaf
index zero. Depth one is the smallest usable balanced stateful tree and adds
one 16-byte authentication node to each signature. The stateless root is zero
in these generated benchmark keys, so they are deliberately stateful-only.
This avoids benchmarking 9,500 spends from one shared stateful key and avoids
the 224-byte authentication path of the earlier depth-14 setup.

The scalable workload no longer uses Python. Rust performs key generation,
SHRINCS signing, BIP-341 sighashing, transaction and block serialization,
proof generation, proof-carrier construction, PoW, negative tests, and block
submission. The Python Core functional test remains only as a small regression
test.

## Measurements

The earlier 64- through 1,900-spend measurements ran through Nix on `large`, a
16-vCPU AMD EPYC Rome machine with 30 GiB RAM. The full-block run used a
22-vCPU Intel C3 machine with 176 GiB RAM, AVX-512, and a 350 GiB local SSD
scratch filesystem. Rust uses `-C target-cpu=native` and the Flock `Slim`
profile.

### Original in-memory baseline

| Metric | 64 spends | 256 spends |
|---|---:|---:|
| Distinct Flockroot addresses | 64 | 256 |
| Explicit key-spend tx weight, excluding proof | 22,016 WU | 88,064 WU |
| SHRINCS SHA-256 compressions | 17,148 | 69,116 |
| Complete proof | 224,805 B | 252,805 B |
| Discounted proof carrier | 224,819 WU | 252,819 WU |
| Prove | 2.371 s | 11.035 s |
| Core validation, node 0 | 0.455 s | 1.379 s |
| Core validation, node 1 | 0.444 s | 1.435 s |
| Peak RSS, complete functional test | 4,274,480 KiB | 16,937,080 KiB |
| Workload block weight | 252,714 WU | 346,770 WU |
| Near-limit block weight | 3,939,614 WU | 3,937,490 WU |
| Workload share of near-limit block | 6.41% | 8.81% |

Proof size grows slowly: adding 192 authorizations from 64 to 256 added 28,000
bytes. Prover time and memory remain approximately linear because the prover
materializes the combined SHRINCS SHA-256 trace.

### Disk-backed prover

The 1,024-, 1,536-, and 1,900-statement memory probes repeat an existing valid
statement set to measure prover capacity. The separate 1,900-spend regtest run
below uses distinct addresses, transactions, and SHRINCS authorizations.

| Statements | Source | Circuit `m` | Proof | Prove | Peak RSS |
|---:|---|---:|---:|---:|---:|
| 64 | real | 31 | 224,805 B | 5.22 s | 2,196,560 KiB |
| 512 | real | 34 | 278,948 B | 34.48 s | 17,268,136 KiB |
| 1,024 | replay capacity probe | 35 | 309,601 B | 71.06 s | 30,291,944 KiB |
| 1,536 | replay capacity probe | 35 | 331,326 B | 71.06 s | 30,261,100 KiB |
| 1,900 | replay capacity probe | 35 | 345,672 B | 73.32 s | 30,264,764 KiB |

At 64 spends, peak RSS falls from 4,274,480 KiB to 2,196,560 KiB. At 512
spends, the completed sequential-fold mode uses 17,268,136 KiB; the earlier
spill-only implementation used 21,578,268 KiB and could not finish a
1,024-statement proof on this host.

The completed real 1,900-spend run produced:

| Metric | Result |
|---|---:|
| Distinct Flockroot addresses | 1,900 |
| Explicit key-spend tx weight, excluding proof | 653,600 WU |
| Complete proof | 346,579 B |
| Discounted proof carrier | 346,593 WU |
| Prove | 72.514 s |
| Core validation, node 0 | 8.569 s |
| Core validation, node 1 | 8.996 s |
| Workload block size | 654,687 B |
| Workload block weight | 1,006,080 WU |
| Near-limit block size | 1,384,052 B |
| Near-limit block weight | 3,923,540 WU |
| Workload share of near-limit block | 25.64% |

### Full-block all-Rust run

| Metric | Result |
|---|---:|
| Distinct Flockroot addresses | 9,500 |
| Independent stateful SHRINCS keys | 9,501 |
| SHRINCS key depth | 1 |
| Explicit key-spend tx weight, excluding proof | 3,268,000 WU |
| SHRINCS SHA-256 compressions | 2,498,500 |
| Circuit | `m = 38` |
| Complete proof | 695,571 B |
| Proof carrier data, including magic and version | 695,580 B |
| Discounted proof contribution, including framing | 695,585 WU |
| Workload block size | 2,227,279 B |
| Workload block weight | 3,969,472 WU |
| Filler | 0 WU |
| Rust SHRINCS key generation | 0.088 s |
| Rust SHRINCS signing | 0.120 s |
| Prove | 1,126.746 s |
| Core validation, node 0 | 30.995 s |
| Core validation, node 1 | 31.026 s |
| Independent Rust proof verification | 29.609 s |
| Observed peak prover RSS | approximately 169 GiB |
| Maximum spill usage | approximately 265 GiB |
| Complete runner wall time | 1,204.087 s |

The transaction weight excluding the proof is 344 WU per key spend. Of each
spend, 96 bytes are the discounted BIP-340 signature and explicit tweak. The
remaining weight is transaction structure and outputs. The proof carrier is
another 695,585 WU. Script-path test spends, ordinary Taproot test spends,
coinbase, and block framing account for the remaining 5,887 WU.

Trace construction took 0.648 seconds for all 2,498,500 SHA-256 compressions,
or about 3.86 million compression traces per second across the machine. This
is not the proof throughput: the complete proof averages about 2,217 logical
compressions per second because zerocheck, encoding, commitments, disk I/O,
and PCS opening dominate.

### Proof breakdown

| Component | 64 spends | 256 spends | 1,900 spends | 9,500 spends |
|---|---:|---:|---:|---:|
| Public authorization/path data | 646 B | 2,566 B | 19,008 B | 95,008 B |
| SHRINCS metadata | 1,992 B | 7,944 B | 58,908 B | 294,508 B |
| Commitment | 65 B | 65 B | 65 B | 65 B |
| Zerocheck | 2,920 B | 2,984 B | 3,048 B | 3,144 B |
| Lincheck | 1,360 B | 1,360 B | 1,360 B | 1,360 B |
| Wiring | 792 B | 856 B | 920 B | 1,016 B |
| PCS opening | 217,024 B | 237,024 B | 263,264 B | 300,464 B |
| Complete proof | 224,805 B | 252,805 B | 346,579 B | 695,571 B |

There is no EC gadget, exact-multiplication GKR, scalar aggregate, or public
array of hidden tweaks in these proofs. The 32-byte explicit tweak is carried
once per key-spend witness instead.

## Block-template updates

Trace generation is cached by SHRINCS authorization. In a 64-spend probe, a
cold run had 64 misses, an unchanged run had 64 hits, and replacing one spend
had 63 hits and one miss. Trace preparation fell to milliseconds, but total
proof time remained about 8.55 seconds because the global proof dominates.

The current monolithic proof cannot be patched after adding, removing, or
reordering a Flockroot spend. Those changes alter the ordered statement set,
Fiat-Shamir transcript, global codeword, and PCS opening. A miner can freeze
the Flockroot subset and still change the coinbase or add, remove, and reorder
ordinary transactions; those transactions are not proof inputs. The witness
commitment and block header must still be rebuilt normally.

Independent fixed-size proof shards would make unchanged shards reusable, but
the current PCS has a large fixed cost per proof. Multiple shard proofs would
consume too much block weight. Compact incremental template updates require a
recursive aggregation or incrementally updateable commitment design rather
than another cache around the current monolithic proof.

## Regtest artifacts

The full-block artifacts were copied locally to:

```text
/home/user/flockroot-full-rust-9500
```

Earlier artifacts remain on `large`:

```text
/home/user/flockroot-explicit-64
/home/user/flockroot-explicit-256
/home/user/flockroot-explicit-512
/home/user/flockroot-explicit-1900-regtest
```

Each directory contains:

- all test keys, addresses, TapTweaks, and signed tweaks;
- the funding transaction;
- every spending transaction;
- SHRINCS proof inputs;
- the serialized Flock proof;
- the full accepted block;
- the exact two-element proof-carrier witness;
- measured timings and sizes.

The keys are deterministic and test-only.

Important 1,900-spend identifiers:

```text
first address: bcrt1zcw8v74clpggcqqyynssgw5sst7ml72a3q8kfpfls66ntenmsgpaqrc5m5t
funding txid:  34f8931e203492b13a25e49e0643eb5d68e261d6c4b3332762358c291bb5651d
block hash:    3657c11b86e11f6e0134cbffe12381144c67f253f0c162958d3d47432df6705e
proof SHA256:  547fa7f947e2cdab479d0fd60471156c44d0794ad4e314451fbd37beddc9b3ea
```

Important 9,500-spend identifiers:

```text
first scriptPubKey: 5220fe59d60c9d4efe9391cf212cb4365cd0bc324129bb7393044204503ce6c1a24a
block hash:          6503e26235840f90417e8017b979343dec21c46f6be8c0701678cb25e6785ff0
proof SHA256:        bd9f7206e05d0dd0f1bd5378210080c825556d4d384912a69cd78e99777b4087
```

## Main commits

`/home/user/shrincs-bip/flock`:

| Commit | Change |
|---|---|
| `41df429` | Preserve the two previous Flockroot constructions |
| `3cb0230` | Publish and verify explicit signed TapTweaks |
| `c9ecdb0` | Add disk-backed block proving mode |
| `87e1f6e` | Cache traces and reuse disk-backed witnesses |
| `b20a6d2` | Replace the block-scale Python harness with Rust |

`/home/user/flock-secp`:

| Commit | Change |
|---|---|
| `bf73bb2` | Add low-memory file-backed proving support |
| `0a3f76c` | Add Ligerito profiles through circuit `m = 38` |

`/home/user/bitcoin/flock`:

| Commit | Change |
|---|---|
| `2f9112fc8b` | Validate explicit tweaks and discounted proof carriers |
| `5de44ec161` | Scale Flockroot block workloads |
| `2edc43767a` | Use independent Rust SHRINCS signers at block scale |

## Validation performed

- `nix build . --override-input flock-secp path:/home/user/flock-secp` passes
  all non-ignored Rust release tests and packages the CLI/static library.
- Rust tests cover both x-only normalization parities and explicit-tweak
  recovery.
- Missing, changed, and duplicate proof carriers are rejected.
- Changed BIP-340 signatures and changed signed tweaks are rejected.
- Variable-depth hidden PQ paths are proved.
- A normal Flockroot script spend still follows the Taproot control-block path.
- Ordinary P2TR key and script spends remain valid in the same block.
- The 64-, 256-, 1,900-, and 9,500-spend blocks are accepted independently by
  two disconnected nodes.
- The 9,500-spend proof also passes the standalone Rust verifier.
- Rust key generation and signing match an exact Python-generated depth-one
  vector.
- The low-memory and prior implementations produce identical 64- and
  512-spend proof bytes.
- The spill-storage and separate-constraint builders have regression tests.
- All non-ignored Flockroot application tests pass in the final Nix release
  build, including the three Rust signer tests.

## Limitations

- Full-block proving requires high-end hardware in the current prototype:
  about 19 minutes, 169 GiB observed RSS, and 265 GiB of temporary storage.
- The proof is global. Changing the Flockroot transaction set requires a new
  proof; cached traces do not materially reduce that cost.
- Spill files are automatically removed on normal completion, but an
  uncatchable process termination such as `SIGKILL` can leave temporary files
  for operational cleanup.
- The proof uses Rust `bincode`, not a stable consensus encoding.
- The proof carrier is a prototype witness convention. Mempool, relay,
  transaction mutation by miners, fee estimation, and template updates are not
  implemented.
- CISA is intentionally absent from this version.
- Witness v2 is active wherever Taproot is active; there is no deployment
  mechanism.
- Public path-order bytes and SHRINCS metadata still grow linearly.
- The `Slim` Flock profile and local Flock modifications need security review.
- SHRINCS internal hashes remain 16 bytes for this feasibility experiment.

## Reproduction

Build the Rust package on the remote host:

```sh
cd /tmp/codex-flockroot/shrincs
nix --extra-experimental-features "nix-command flakes" build . \
  --override-input flock-secp path:/home/user/flock-secp \
  -o /tmp/codex-flockroot/flockroot-explicit-result
```

Run the all-Rust workload against the modified Core binaries:

```sh
FLOCKROOT_SPILL_DIR=/mnt/flock-spill/prover \
FLOCKROOT_TRACE_CACHE_DIR=/mnt/flock-spill/trace-cache \
/tmp/codex-flockroot/flockroot-explicit-result/bin/flockroot-regtest \
  --bitcoind /home/user/bitcoin/flock/build/bin/bitcoind \
  --bitcoin-cli /home/user/bitcoin/flock/build/bin/bitcoin-cli \
  --work-dir /mnt/flock-spill/regtest \
  --spends 9500
```

The smaller Core functional regression is:

```text
/home/user/bitcoin/flock/test/functional/feature_flockroot.py
```

It can still use the Python implementation for cross-checking, but it is not
used for block-scale key generation, signing, or benchmarking. Set
`FLOCKROOT_SPILL_DIR` to a filesystem with at least 300 GiB free for the
9,500-spend run.
