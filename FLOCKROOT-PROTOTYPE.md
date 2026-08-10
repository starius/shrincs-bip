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

### Compact encoding and bounded batches

The optimized proof format makes the public linear data compact:

- Taproot path directions are packed as bits, with one depth byte per spend.
- Stateful and stateless metadata tags are packed as bits.
- A stateful leaf index uses only as many bytes as its tree depth requires.
- The stateful grinding counter is private. The circuit still proves that it
  produces the public grinding digest.

The prover can also split at authorization boundaries before the number of
real compressions crosses a configured limit. The default limit is `2^21`.
For 9,500 spends this produces these two batches:

| Batch | Spends | Real compressions | Padded slots | Circuit |
|---:|---:|---:|---:|---:|
| 0 | 7,973 | 2,096,893 | 2,097,152 | `m = 37` |
| 1 | 1,527 | 401,607 | 524,288 | `m = 35` |
| Total | 9,500 | 2,498,500 | 2,621,440 | - |

The old monolithic circuit padded the same 2,498,500 compressions to 4,194,304
slots at `m = 38`. Bounded batches therefore remove 37.5% of the padded slots,
but each batch needs its own commitment, checks, and PCS opening.

The following measurements used the same 9,500 independent authorizations on
an N2 high-memory machine with 32 vCPUs and 251 GiB RAM. Rayon was limited to
22 threads. The proof used the Flock `Slim` profile and code compiled with
`-C target-cpu=native`. Small probes found that the `Fast` profile was about
20% faster but made the proof nearly twice as large, so it was not used for
the full workload.

| Metric | Two-batch in-memory | Two-batch spill/recompute |
|---|---:|---:|
| Complete proof | 747,013 B | 747,013 B |
| Prove | 136.541 s | 1,371.963 s |
| Verify | 24.749 s | 24.869 s |
| Peak RSS | 229,323,180 KiB | 141,246,780 KiB |
| Peak temporary disk | 757,760 B | 90,202,796,032 B |

The two modes produced byte-for-byte identical proofs. The fast in-memory run
proved 18,299 logical SHA-256 compressions per second. The spill mode discards
PCS prover data after commitment, computes and spills the constraint tables
separately, and later recomputes the PCS data for opening. Its temporary files
were removed after the proof completed.

The Flock profile is selectable with `--profile fast|slim|secure`. The selected
profile has a canonical one-byte encoding in the block proof, and verification
rejects a profile mismatch. `Slim` remains the default. Repeating the two-batch
in-memory measurement with the `Fast` profile gave:

| Profile | Complete proof | Prove | Verify | Peak RSS | Logical compressions/s |
|---|---:|---:|---:|---:|---:|
| `Slim` | 747,014 B | 136.541 s | 24.749 s | 218.7 GiB | 18,299 |
| `Fast` | 1,225,782 B | 101.540 s | 24.910 s | 184.4 GiB | 24,606 |

The measured `Slim` artifact is 747,013 bytes because it predates the one-byte
profile field; the current encoding adds that byte without changing its proof
machinery. `Fast` is 25.6% faster and uses 15.7% less peak memory, but its proof
is 478,768 bytes, or 64.1%, larger than `Slim`. The entire increase is in the
PCS openings: 1,030,752 bytes with `Fast` versus 551,984 bytes with `Slim`.

For minimum proof size, the prover was run with one `m = 38` batch and the
spill/recompute mode:

| Metric | Compact monolithic proof |
|---|---:|
| Complete proof | 491,300 B |
| Prove | 2,340.916 s |
| Verify | 28.732 s |
| Peak RSS | 260,747,592 KiB |
| Peak temporary disk | 180,389,232,640 B |

This proof is 204,271 bytes, or 29.4%, smaller than the previous 695,571-byte
proof. Substituting it into the earlier 9,500-spend block reduces the block
weight from 3,969,472 WU to 3,765,201 WU. The peak RSS includes file-backed
mapped pages; no swap was used, and all spill files were removed after proving.

The compact public sections changed as follows:

| Component | Previous | Compact, two batches | Compact, monolithic |
|---|---:|---:|---:|
| Public authorization/path data | 95,008 B | 11,886 B | 11,886 B |
| SHRINCS metadata | 294,508 B | 172,210 B | 172,199 B |
| Total | 389,516 B | 184,096 B | 184,085 B |

The monolithic encoding saves 205,431 bytes, or 52.7%, in those sections. The
second PCS opening and checks add more than this saving, so the fast two-batch
proof is 51,442 bytes larger than the previous monolithic proof. Substituting
it into the earlier 9,500-spend block would raise its weight from 3,969,472 WU
to 4,020,914 WU, above Bitcoin's 4,000,000-WU limit. A prover-only
`FLOCKROOT_MAX_BATCH_COMPRESSIONS` setting permits a monolithic compact proof
when minimum proof size is more important than padded work and prover
resources.

The exact optimized proof contents are:

| Component | Two batches | Monolithic |
|---|---:|---:|
| Public authorization/path data | 11,886 B | 11,886 B |
| SHRINCS metadata | 172,210 B | 172,199 B |
| Commitment | 130 B | 65 B |
| Zerocheck | 6,160 B | 3,144 B |
| Lincheck | 2,720 B | 1,360 B |
| Wiring | 1,904 B | 1,016 B |
| PCS opening | 551,984 B | 301,616 B |
| Framing | 19 B | 14 B |
| Complete proof | 747,013 B | 491,300 B |

The generic SHRINCS hash-graph bridge still uses a `2^16`-bit block while
Flock's fixed SHA-256 circuit uses `2^15`. The bridge exposes the input state,
message block, and output state so arbitrary SHRINCS hash calls can be wired
together. Packing those bytes without proving their extraction and routing
would be unsound. Removing this remaining factor requires a specialized
byte-routing or copy argument; it is not a serialization-only change.

### Stock SHA-256 circuit with packed routing

The remaining bridge was replaced with Flock's stock `2^15`-bit SHA-256
circuit. Whole aligned 128-bit words use circuit copy constraints. Mixed words
use small routing gates which assemble the required bytes while leaving other
bytes private. SHA checks, route checks, wiring, and the PCS opening are in one
jagged-union circuit proof.

The final 9,500-spend run had 2,498,500 SHA-256 compressions and used two
batches. The larger batch contained 2,096,893 compressions and 4,216,849
routing gates at dense `m=36`; the smaller batch used dense `m=34`.

| Measurement | Generic `2^16` bridge | Stock `2^15` SHA + routing |
|---|---:|---:|
| Complete proof | 747,013 B | 731,250 B |
| Proving | 136.5 s | 142.6 s |
| Verification | 24.7 s | 60.1 s |
| Peak prover RSS | 218.7 GiB | 167.1 GiB |
| Temporary disk | 0 | 0 |

The exact new proof contents are:

| Component | Bytes |
|---|---:|
| Public authorization/path data | 11,886 |
| SHRINCS metadata | 172,210 |
| Commitments | 138 |
| Zerocheck | 6,160 |
| Lincheck | 2,720 |
| Circuit wiring | 29,104 |
| PCS openings | 509,008 |
| Framing | 24 |
| Complete proof | 731,250 |

The narrower SHA relation reduced the PCS openings by 42,976 bytes and peak
memory by 51.6 GiB. The explicit routing circuit added 27,200 bytes relative
to the old sparse wiring proof, so the net proof reduction is 15,763 bytes.
It also made the verifier rebuild and check a large explicit wiring graph,
which accounts for the verification regression. In-place witness generation
removes staging copies, and the scratch allocator is cleared between the two
independent batches; the later PCS phases still dominate peak memory.

### Routing verifier optimization

The 60.1-second result above included 39.2 seconds rebuilding the routing
graph, 5.0 seconds rebuilding public traces, 3.9 seconds constructing Flock
circuits, and 8.8 seconds in cryptographic verification. The verifier was
changed without changing the circuit digest, proof bytes, or proved relation:

- public traces and the two independent proof batches are verified in
  parallel;
- ordered trace constraints are compiled as a stream instead of being copied
  into a global hash table and sorted again;
- SHA/public endpoints use dense integer identifiers, route inputs use flat
  storage, and the endpoint partition is built before materializing wire
  classes;
- Flock constructs its dense wiring permutation only for proving. Verification
  evaluates the same permutation-tag polynomial as the identity polynomial
  plus corrections for nontrivial wire cells;
- canonical wire-class sorting is parallel.

Three full 9,500-spend verification runs took 11.50, 11.42, and 11.41 seconds.
Peak verifier RSS was about 9.0 GiB, down from about 20.0 GiB. The proof remains
731,250 bytes. Regenerating the full proof took 107.7 seconds with 166.5 GiB
peak RSS. It was byte-for-byte identical to the proof generated before the
verifier changes. A fresh 64-spend prove/verify round trip produced a
174,176-byte proof in 0.98 seconds and verified it in 0.17 seconds.

### Verifier memory optimization

Phase-level RSS measurements showed that byte-level SHA routing constraints
and millions of small wire-class allocations, rather than cryptographic proof
verification, dominated verifier memory. The verifier was changed to:

- consume traces while compiling the graph instead of retaining and copying
  them;
- store each byte constraint in two packed 32-bit words;
- consume the graph when constructing the verifier circuit, dropping
  prover-only compression and routing data;
- use one bit per padded circuit cell for duplicate detection instead of one
  `u32` owner;
- allocate each wire class at its exact final size; and
- verify proof batches sequentially by default, releasing allocator and Flock
  scratch state between batches. Set `FLOCKROOT_VERIFY_PARALLEL_BATCHES=1` to
  retain parallel batch verification.

Three 9,500-spend runs in each mode produced the following results:

| Batch verification | Times | Median | Peak RSS |
|---|---|---:|---:|
| Sequential | 11.712, 11.779, 11.869 s | 11.779 s | 3.88-3.92 GiB |
| Parallel | 10.047, 10.190, 10.090 s | 10.090 s | 4.24-4.47 GiB |

Both modes verified the existing 731,250-byte full proof with unchanged
circuit and public digests. A newly generated 64-spend proof was byte-for-byte
identical to the previous artifact: 174,176 bytes with SHA-256
`caadfd262bbe767e588bfce37a4839e70162c5f9dfbfd7745326e76b1d19f33a`.

### Flat graph and bounded trace reconstruction

A second verifier-memory pass changed the graph representation and trace
reconstruction:

- wire classes are stored as flat cell and offset arrays instead of millions
  of separately allocated vectors;
- canonical class order is a packed index array, avoiding a second copy of all
  cells while sorting;
- offsets, class order, route inputs, and graph endpoints use packed 32-bit
  indices;
- the circuit cycle check uses flat adjacency storage;
- equal public constants are represented by one public circuit cell and all
  uses are wired to it; and
- verification reconstructs traces in bounded parallel chunks of 256 and
  feeds them directly into graph compilation. The chunk size can be changed
  with `FLOCKROOT_VERIFY_TRACE_CHUNK`.

Interning constants is a circuit change, not only an in-memory representation
change. It enforces the same equalities: every destination formerly wired to
an independent copy of a public value is instead wired to one public cell with
that value. The circuit digest and proof bytes therefore changed. In the
larger proof batch, this reduced public circuit words from 8,108,523 to 64,288
and wire classes from 14,573,746 to 6,529,511.

Three sequential 9,500-spend verification runs had end-to-end wall times of
8.14, 8.47, and 8.12 seconds. Their peak RSS values were 1,099,928, 1,090,920,
and 1,094,744 KiB, or about 1.04 GiB. Internal block-verification times were
7.265, 7.593, and 7.241 seconds.

The regenerated two-batch proof is 731,602 bytes. It took 112.81 seconds to
prove and used 170,434,604 KiB (162.5 GiB) peak RSS. Its contents are:

| Component | Bytes |
|---|---:|
| Public authorizations | 11,886 |
| SHRINCS metadata | 172,210 |
| Commitments | 138 |
| Zerocheck | 6,160 |
| Lincheck | 2,720 |
| Wiring | 29,104 |
| PCS openings | 509,360 |
| Framing | 24 |

Caching a complete circuit was considered but not used. Its topology depends
on the block's SHRINCS metadata and Taproot paths, so it would only avoid work
when verifying the same block again. A padded universal circuit would also
increase proving work.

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

The optimized Flock-only proof artifacts and measurements are in:

```text
/home/user/flockroot-optimized-9500
```

This directory contains the two-batch in-memory proof, the byte-identical
two-batch spill/recompute measurements, and the compact monolithic proof.

```text
two-batch proof SHA256:  6a9d86f71a7173f95c6ca7e51838ee0d6877b26e3347e246d90dc5cb9fc66678
monolithic proof SHA256: bcab9658fb8c0696bc0f8d1057b802d3b82b07de2c6c2759ac2f82f0f69de91b
```

The two-batch `Fast`-profile artifact and measurements are in:

```text
/home/user/flockroot-fast-9500

proof SHA256: f289421818ea87607ac66fc04b9335452ad46964aa334200015989446f82c57c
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
| `a816d14` | Report individual prover phase timings |
| `9bfd111` | Compact block proof metadata and path directions |
| `c4b7816` | Split block proofs to avoid large padding jumps |
| `30438e4` | Keep stateful grinding counters private |
| `ad6affb` | Add the PCS recompute/spill prover mode |
| `e335f21` | Report exact compact proof component sizes |
| `e4c2a81` | Make the prover batch limit configurable |
| `1ad588d` | Make the block proof profile selectable |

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
- The optimized in-memory and spill/recompute modes produce identical
  9,500-spend proof bytes, and both pass standalone verification.
- The spill-storage and separate-constraint builders have regression tests.
- All non-ignored Flockroot application tests pass in the final Nix release
  build, including the three Rust signer tests.

## Limitations

- Full-block proving still requires high-end hardware. The stock-SHA routing
  proof took 142.6 seconds and 167.1 GiB peak RSS without temporary disk.
  Earlier spill/recompute work lowered memory to 134.7 GiB at the cost of
  84.0 GiB temporary disk and about 23 minutes.
- Bounded batches reduce padded computation but add another PCS proof. The
  measured two-batch proof does not fit with all 9,500 spends in the previous
  near-limit Bitcoin block; use a compact monolithic proof when block space is
  the constraint.
- The stock `2^15` SHA circuit is now used. Its byte-routing gates and explicit
  circuit wiring save proof space and memory, but increase verification from
  24.7 to 60.1 seconds in the full-block run.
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
FLOCKROOT_RECOMPUTE_PCS=1 \
FLOCKROOT_MAX_BATCH_COMPRESSIONS=4294967295 \
FLOCKROOT_TRACE_CACHE_DIR=/mnt/flock-spill/trace-cache \
/tmp/codex-flockroot/flockroot-explicit-result/bin/flockroot-regtest \
  --bitcoind /home/user/bitcoin/flock/build/bin/bitcoind \
  --bitcoin-cli /home/user/bitcoin/flock/build/bin/bitcoin-cli \
  --work-dir /mnt/flock-spill/regtest \
  --spends 9500 \
  --profile slim
```

The smaller Core functional regression is:

```text
/home/user/bitcoin/flock/test/functional/feature_flockroot.py
```

It can still use the Python implementation for cross-checking, but it is not
used for block-scale key generation, signing, or benchmarking. The prover-only
`FLOCKROOT_MAX_BATCH_COMPRESSIONS` setting above selects one compact `m = 38`
batch. Omit it to use the default `2^21` compression limit. Set
`FLOCKROOT_SPILL_DIR` to a filesystem with at least 200 GiB free for the
monolithic 9,500-spend run.
Use `--profile fast` for the larger but faster Flock profile.
