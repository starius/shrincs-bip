# Flockroot prototype report

Flockroot is an experimental SegWit v2 construction with an EC spending path
and a mandatory companion SHRINCS authorization. The ordinary key-spend
witness is exactly one 64-byte EC signature. SHRINCS keys and signatures, the
PQ leaf, its Taproot path, and the individual TapTweaks are private inputs to
one block-level Flock proof.

The final prototype keeps secp256k1 arithmetic outside Flock. Flock proves the
SHRINCS and SHA-256 relations and one exact scalar aggregate. Native validation
checks one batched EC equation. This is substantially smaller and faster than
the earlier circuit which implemented secp256k1 inside Flock.

The implementation supports:

- stateful and stateless SHRINCS authorizations in the same proof;
- a PQ authorization leaf at any depth in the Taproot tree;
- ordinary one-input recoverable EC signatures;
- BIP-459-style full CISA with one recovered key per group;
- BIP-458-style half CISA with one recovered key per group;
- ordinary Flockroot script-path spending with a standard control block;
- ordinary P2TR key-path and script-path transactions in the same block.

A near-limit block with 64 Flockroot key spends, one Flockroot script spend,
and 16 ordinary P2TR spends was accepted by two disconnected nodes. The key
spends included 32 ordinary recoverable signatures, full CISA groups of sizes
1 and 15, and half CISA groups of sizes 1 and 15.

## Address construction

Let:

- `P` be the even-Y internal EC point;
- `K` be a SHRINCS authorization leaf;
- `path` be zero or more TapBranch siblings;
- `T = TapTreeRoot(K, path)`;
- `u = H_TapTweak(x(P) || T)`;
- `Q = P + u*G` before x-only output normalization.

The output is:

```text
scriptPubKey = OP_2 <x(Q)>
```

The SHRINCS leaf used by this prototype is:

```text
K = H_Flockroot/PQLeaf(version_0 || shrincs_public_key)
```

`K` does not need to be a top-level Taproot sibling. Flock privately hashes the
leaf through a variable-depth sequence of sorted TapBranch nodes. The proof
publishes one order bit per level so the verifier can reconstruct the circuit
shape, but the sibling hashes remain private.

Script-path spending is unchanged. It reveals a normal script and control
block, including every sibling needed to open that script to `Q`. It does not
trust Flock for the script commitment. For example, the test has a script leaf
whose control block contains a depth-one sibling that is itself the parent of
the PQ leaf.

## Ordinary key spend

The ordinary EC signature uses a shifted Schnorr response. With output secret
`q`, effective internal secret `p`, public nonce `R = r*G`, and

```text
e = H_Flockroot/challenge(R_x || Q_x || m),
```

the signer computes:

```text
s = r - p + e*q mod n.
```

The verifier recovers the effective internal point directly:

```text
P_effective = R + e*Q - s*G.
```

The recovered point parity records whether x-only output normalization negated
`P` and `u`. The transaction witness remains:

```text
<64-byte recoverable EC signature>
```

Nonce derivation commits to the effective internal point, output key, message,
and a retry counter and uses scheme-specific tags. Tests cover both output
parities, mutations, and domain separation from BIP-340.

## Hash-only Flock proof

For each key spend, Flock proves:

1. A valid stateful or stateless SHRINCS signature over `m`.
2. The hidden SHRINCS public key hashes to `K`.
3. The hidden TapBranch path hashes `K` to `T`.
4. `u = H_TapTweak(x(P) || T)`.
5. The signed TapTweak values contribute to one exact scalar aggregate.

Flock does not prove an elliptic-curve operation. It exposes the exact integer:

```text
A = sum(alpha_i * v_i)
```

where `alpha_i` is a deterministic 128-bit coefficient and:

```text
v_i = u_i       when Q_i was not x-only-negated
v_i = n - u_i   when Q_i was x-only-negated.
```

`A` is encoded as seven 64-bit limbs, or 56 bytes, for every allowed block
size. Flock wires every private SHA-256 TapTweak output to the scalar
accumulator and proves the exact, unreduced integer sum. Native validation
reduces it modulo `n` and checks one equation:

```text
sum(alpha_i * Q_i)
  = sum(alpha_i * P_effective_i) + (A mod n)*G.
```

The coefficient seed commits to all `(Q, m, P, parity)` statements. The Flock
transcript commits to the same statements, the path-order data, SHRINCS
metadata, compression count, and `A`.

This removes the earlier 32-byte public `u_i` value from every spend. Public
data still has small linear components: one path-order byte per hidden
TapBranch level and SHRINCS trace-shape metadata per authorization.

If Flock soundness fails, an attacker still needs to satisfy the native EC
batch equation for the fixed outputs. Turning chosen internal keys and a
chosen aggregate tweak into the fixed output points requires solving the EC
relation. A formal reduction for the deterministic batch coefficients is still
required before treating this as a deployable construction.

## Full and half CISA

CISA groups use the 32-byte output witness program as the coefficient label in
place of the initially hidden internal public key. This removes the circular
dependency which would result from hashing the recovered key itself.

### Full aggregation

The final full-aggregation equation is:

```text
s*G = R + sum(c_i * P_i).
```

The list hash and each `c_i` commit to every `(Q_i, m_i)` label and to `R`.
One omitted key is recovered as:

```text
P_j = c_j^-1 * (s*G - R - sum(i != j, c_i*P_i)).
```

The Rust library simulates BIP-459's two-nonce DahLIAS session: every signer
produces two nonces, the session derives a nonce coefficient, each signer
produces a partial response, and the responses are summed. The prototype uses
Flockroot-specific tags and labels. A production implementation still needs a
fully specified interactive API, nonce lifecycle, and formal proof for the
label substitution.

### Half aggregation

For half aggregation:

```text
s*G = sum(z_i * (R_i + e_i*P_i)).
```

Both `e_i` and the incremental randomizer transcript use `(Q_i, m_i)` rather
than an initially hidden `P_i`. One omitted key is recovered as:

```text
P_j = (z_j*e_j)^-1
      * (s*G - sum(z_i*R_i) - sum(i != j, z_i*e_i*P_i)).
```

The omitted key is the key of the input carrying the aggregate signature.

### Witness encoding

The prototype reserves suffix `0x04` for full CISA and `0x05` for half CISA.
These are invalid BIP-341 sighash bytes. Bit `0x80` records output negation.
Every input has one witness element:

```text
ordinary:       <signature_64>
full carrier:   <aggregate_signature_64 || marker>
full known key: <internal_key_x_32 || marker>
half carrier:   <R_0 || ... || R_(n-1) || s || marker>
half known key: <internal_key_x_32 || marker>
```

For a group of `n` inputs, excluding CompactSize framing:

```text
full CISA = 33*n + 32 bytes
half CISA = 65*n bytes
```

One-input full and half groups are both 65 bytes. They are one byte larger than
the prototype's ordinary 64-byte mode, but no separate aggregate transaction
shape is needed.

The 16-spend regtest produced these exact witness element sizes:

```text
ordinary: [[64]]
full n=1: [[65]]
full n=3: [[65], [33], [33]]
half n=1: [[65]]
half n=3: [[129], [33], [33]]
```

Changing an aggregate signature usually recovers a different point rather than
making the aggregate equation syntactically invalid. The spend is rejected
when that point fails the Flock-proven output opening. Tests cover this composed
failure for both full and half aggregation.

## Bitcoin Core prototype

Bitcoin Core is in `/home/user/bitcoin/flock`. Witness v2 with a 32-byte
program is treated as Flockroot wherever Taproot is active in this prototype.

Key-path inputs are collected per transaction. A transaction may use ordinary
recoverable signatures or one full/half CISA group. Script-path inputs continue
through normal Taproot commitment and tapscript validation.

The aggregate Flock proof is carried once in a coinbase output:

```text
OP_RETURN <"FLOCKRT\0" || carrier_version_u8 || proof>
```

This is prototype transport only. It pays base weight and is not a proposed
final block encoding.

Missing, corrupted, duplicate, unsupported-version, oversized, and unnecessary
proof carriers are rejected. Corrupted full and half CISA carriers are also
rejected with an otherwise valid block proof.

## Measurements

All compilation and measurements ran through Nix on `large`, a 16-vCPU AMD
EPYC Rome machine with 30 GiB RAM. Rust uses `-C target-cpu=native`.

### Architecture comparison

| Construction | 16-spend proof | Prove | Peak prover RSS | Core validation |
|---|---:|---:|---:|---:|
| secp256k1 inside Flock | 334,557 B | 70.38 s | 18,272,512 KiB | 10.41 s |
| hash-only Flock + native batch | 257,979 B | 10.34 s | 3,498,868 KiB* | 0.83 s |

`*` The 16-spend RSS was measured immediately before CISA integration. CISA
does not change the Flock circuit size for a fixed number of authorizations.

### Current mixed blocks

| Flockroot key spends | 16 | 64 |
|---|---:|---:|
| Ordinary recoverable spends | 8 | 32 |
| Full CISA groups | 1, 3 | 1, 15 |
| Half CISA groups | 1, 3 | 1, 15 |
| Stateful / stateless SHRINCS | 15 / 1 | 63 / 1 |
| SHRINCS SHA-256 compressions | 5,646 | 18,420 |
| Proof size | 257,979 B | 315,675 B |
| Prove in functional test | 10.53 s | 45.53 s |
| Independent timed prove | not rerun | 46.15 s |
| Peak prover RSS | 3,498,868 KiB* | 12,462,096 KiB |
| Independent verify | 1.17 s* | 2.62 s |
| Peak verifier RSS | 649,148 KiB* | 2,154,216 KiB |
| Core validation, node 0 | 0.845 s | 2.051 s |
| Core validation, node 1 | 1.268 s | 2.658 s |
| Near-limit block size | 983,469 B | 990,366 B |
| Near-limit block weight | 3,927,915 WU | 3,946,929 WU |

The proof grew by 57,696 bytes from 16 to 64 authorizations. Proving time and
memory remain approximately linear because the native prover materializes the
combined SHRINCS SHA-256 trace. Proof size and verification remain moderate;
prover memory is not yet suitable for continuous block-template rebuilding.

### Proof breakdown

| Component | 16 spends | 64 spends |
|---|---:|---:|
| path-order authorizations | 166 B | 646 B |
| SHRINCS metadata | 589 B | 2,077 B |
| scalar aggregate | 56 B | 56 B |
| commitment | 73 B | 73 B |
| Boolean proof | 4,345 B | 4,409 B |
| element proof | 1,137 B | 1,201 B |
| wiring proof | 19,656 B | 21,304 B |
| u64 multiplication GKR | 76,808 B | 87,048 B |
| fixed lookup GKR | 136 B | 136 B |
| PCS opening | 155,008 B | 198,720 B |
| total | 257,979 B | 315,675 B |

## Regtest artifacts

Artifacts remain on `large`:

```text
/tmp/flockroot-cisa-final-artifacts
/tmp/flockroot-cisa-64-artifacts
```

Each directory contains deterministic test keys, the SHRINCS secret and public
keys, funding and spending transactions, proof input, serialized proof, full
block, and metrics. The keys are test-only.

Important 16-spend identifiers:

```text
address:      bcrt1zu083l0vpwm5tk0r8d0qd58q7c4mv8epad9qtzdhpw83tz6xvss3qy9rrmp
funding txid: 7684b8d0e9400f273e6e771f3783bebb03bca8dcbe24af86445a0b15499c6d30
block hash:   26d58c45deb921924394f4998009c92ae5b9d7074aee32d670c6c1267df6b1a2
proof SHA256: 3705338bbb1b23153796499d343ef753221d8cdab19191dcf55a20d01e73514c
```

Important 64-spend identifiers:

```text
address:      bcrt1z3nhpa4ur47qn5le42zn8rdsyxg8wj42qzryspg5zjr8uza3ymycsqxe4ns
funding txid: 354a323609d12b24bcc094272409d8a892569fc88fd10895394473d9db150054
block hash:   67eb05c28b14cc8839d574f7114925ce1e6fab849822e37639e9e25faae86031
proof SHA256: de9906bd9c38051016c97098aea2e86df05e8a4d1db35a35f4048a9faaf98650
```

## Main commits

`/home/user/flock-secp`:

| Commit | Change |
|---|---|
| `81208ed` | Batch private TapTweak scalars with the SHA bridge |
| `72b2b44` | Bound union-find depth in large wiring graphs |
| `f86694e` | Add the SHA-256 byte bridge |

`/home/user/shrincs-bip/flock`:

| Commit | Change |
|---|---|
| `adca031` | Add shifted-nonce recoverable Schnorr |
| `e634b95` | Move EC recovery outside Flock |
| `6b28544` | Replace per-spend tweaks with one scalar aggregate |
| `e59f89f` | Add full and half CISA recovery equations |
| `efbcf03` | Feed aggregate-recovered keys into the block proof |
| `17ed05f` | Simulate the two-nonce full signing protocol |

`/home/user/bitcoin/flock`:

| Commit | Change |
|---|---|
| `403d5077fe` | Validate hash-only Flockroot key spends |
| `4ad557407a` | Add mixed normal/Flockroot block workloads |
| `890fd529dd` | Validate full and half CISA groups |

## Validation performed

- All non-ignored Rust release tests pass remotely.
- `nix build .` builds the CLI, static library, header, and tests.
- Ordinary recovery covers both output parities and rejects changed openings.
- Full and half aggregation recover every omitted position in five-input unit
  tests.
- One-input full and half payloads are both 65 bytes.
- Arbitrary-depth PQ paths change the output commitment and verify in Flock.
- Stateful and stateless SHRINCS traces match the Python implementation.
- Missing, changed, and duplicate proof carriers are rejected.
- Changed full and half aggregate carriers are rejected by the composed EC and
  Flock opening validation.
- The 16- and 64-spend near-limit blocks are independently accepted by two
  disconnected nodes.

## Limitations

- The 64-authorization prover needs about 11.9 GiB RSS. The combined SHA trace
  must become streaming, incremental, or separately committed before this is a
  practical miner implementation.
- Full CISA uses an adapted BIP-459 signing simulation, not a production
  multi-wallet protocol or PSBT flow.
- Replacing public keys with output labels in full/half aggregation requires a
  formal security proof.
- The deterministic coefficient batch for Taproot openings needs a formal
  reduction, including adversarially chosen statement sets.
- CISA loses ordinary batch verification across independent aggregate groups.
- Verifier topology is rebuilt for every block and is not cached.
- The proof uses Rust `bincode`, not a stable consensus encoding.
- The coinbase OP_RETURN carrier is not a final Flock section and pays base
  weight.
- Witness v2 is activated wherever Taproot is active in this prototype. There
  is no deployment mechanism.
- Mempool, relay, fee estimation, mining-template updates, wallet support, and
  incremental proving are absent. Tests construct blocks directly.
- Public path-order bytes and SHRINCS metadata still grow linearly.
- The `Slim` Flock profile and the Flock modifications need security review.
- SHRINCS internal hashes remain 16 bytes for this feasibility experiment.

## Reproduction

Rust builds and tests only on the remote build machine:

```sh
cd /tmp/codex-flockroot/shrincs
NIX_CONFIG="experimental-features = nix-command flakes" \
  nix build . --override-input flock-secp path:/home/user/flock-secp
```

The Core functional test is:

```text
/home/user/bitcoin/flock/test/functional/feature_flockroot.py
```

Use `--flockroot-spends=16` or `64`; the CLI and SHRINCS Python paths are
required test arguments.
