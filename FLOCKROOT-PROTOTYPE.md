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

For the 256-spend run:

```text
proof                         252,805 bytes
magic and carrier version           9 bytes
CompactSize witness framing          5 bytes
discounted proof contribution 252,819 WU
hypothetical base contribution 1,011,276 WU
```

This is prototype transport, not a complete relay or mining interface.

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

The largest run contains:

- 256 Flockroot key spends from 256 distinct SegWit v2 addresses;
- 256 stateful SHRINCS authorizations;
- one Flockroot script-path spend;
- eight ordinary P2TR key-path spends;
- eight ordinary P2TR script-path spends.

Two disconnected nodes accepted the same block independently. The block was
then padded with deterministic coinbase `OP_RETURN` outputs to exercise a
near-limit block.

The distinction matters: the useful workload is 346,770 WU, while the final
block is 3,937,490 WU. The remaining 3,590,720 WU is filler. A block filled
entirely with proved key spends was not demonstrated because the 256-spend
prover already needs 16.2 GiB RSS, and the next circuit-size step is not safe
on the 30 GiB host.

## Measurements

All compilation and measurements ran through Nix on `large`, a 16-vCPU AMD
EPYC Rome machine with 30 GiB RAM. Rust uses `-C target-cpu=native` and the
Flock `Slim` profile.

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

### Proof breakdown

| Component | 64 spends | 256 spends |
|---|---:|---:|
| Public path-order data | 646 B | 2,566 B |
| SHRINCS metadata | 1,992 B | 7,944 B |
| Commitment | 65 B | 65 B |
| Zerocheck | 2,920 B | 2,984 B |
| Lincheck | 1,360 B | 1,360 B |
| Wiring | 792 B | 856 B |
| PCS opening | 217,024 B | 237,024 B |
| Complete proof | 224,805 B | 252,805 B |

There is no EC gadget, exact-multiplication GKR, scalar aggregate, or public
array of hidden tweaks in these proofs. The 32-byte explicit tweak is carried
once per key-spend witness instead.

## Regtest artifacts

Artifacts remain on `large`:

```text
/home/user/flockroot-explicit-64
/home/user/flockroot-explicit-256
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

Important 256-spend identifiers:

```text
first address: bcrt1zelkxed7am5yxqvm2ldtvjl0cr4qn52hz2fhvrfwzgpyjdmwq4p4qxwr3yw
funding txid:  cd8a431ae1b1344c58c541d23c2481470aace79e98b52c374b9988d0fa39f9a9
block hash:    15930b93785d96e7750be47ffb9d99230026f7f4abb708f8089602fe61f156e7
proof SHA256:  69ac383cbc284435552d15cface9479b060021de3c86403b1cf06796b4db329b
```

## Main commits

`/home/user/shrincs-bip/flock`:

| Commit | Change |
|---|---|
| `41df429` | Preserve the two previous Flockroot constructions |
| `3cb0230` | Publish and verify explicit signed TapTweaks |

`/home/user/bitcoin/flock`:

| Commit | Change |
|---|---|
| `2f9112fc8b` | Validate explicit tweaks and discounted proof carriers |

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
- The 64- and 256-spend near-limit blocks are accepted independently by two
  disconnected nodes.

## Limitations

- The useful 256-spend workload fills only 8.81% of block weight. The accepted
  near-limit block uses filler for the remainder.
- The 256-authorization test peaks at 16.2 GiB RSS. Continuous block-template
  rebuilding and a genuinely spend-filled block need a streaming, incremental,
  or partitioned prover.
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

The Core functional workload is:

```text
/home/user/bitcoin/flock/test/functional/feature_flockroot.py
```

Pass `--flockroot-spends=64` or `256`, together with the CLI, SHRINCS Python
directory, Core test configuration, and artifact directory arguments.
