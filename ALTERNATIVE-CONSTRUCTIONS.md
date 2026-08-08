# Historical Flockroot constructions

This file records two constructions implemented before the explicit-tweak
variant. They are not the active prototype, but their results are useful if
Flock gains more efficient secp256k1 or integer-multiplication protocols.

## secp256k1 inside Flock

Let `P` be the hidden internal EC point, `T` the hidden tree root containing
the SHRINCS authorization, and:

```text
u = H_TapTweak(x(P) || T)
Q = xonly_normalize(P + u*G)
```

The transaction contains an ordinary BIP-340 signature under the output key
`Q`. Flock privately verifies the SHRINCS signature, reconstructs `T`, computes
`u`, performs the secp256k1 scalar multiplication and point addition, and
checks that the resulting x-only point is the witness program `Q`.

This is the cleanest interface. The transaction does not reveal `P` or `u`,
and the EC layer remains ordinary BIP-340, so batch verification, MuSig2,
FROST, and CISA do not need signature-scheme changes. It was not practical
with the implemented generic secp256k1 gadget:

| Workload | Proof | Prove | Peak prover RSS | Core validation |
|---|---:|---:|---:|---:|
| 16 key spends | 334,557 B | 70.38 s | 18,272,512 KiB | 10.41 s |

The circuit represented secp256k1 field and group operations through generic
limb arithmetic. A dedicated fixed-base protocol, EC lookup tables, or a
batched exponentiation protocol may make this construction worth revisiting.

Relevant history in `/home/user/flock-secp` and this repository predates commit
`e634b95` (`Move EC recovery outside Flock`).

## Private tweaks with a scalar aggregate

This construction moved EC arithmetic back to native validation. It used a
shifted-response Schnorr signature to recover the effective internal point:

```text
e = H_Flockroot/challenge(R_x || Q_x || m)
s = r - p + e*q mod n
P_effective = R + e*Q - s*G
```

For each spend, Flock privately computed the raw TapTweak `u_i`. After x-only
output normalization, the effective tweak was:

```text
v_i = u_i       if the raw output point was not negated
v_i = n - u_i   if the raw output point was negated
```

Instead of publishing every `v_i`, Flock proved one exact scalar aggregate:

```text
A = sum(alpha_i * v_i)
```

The deterministic 128-bit coefficients committed to all output keys,
messages, recovered internal points, and parity bits. Native validation
checked one batched EC equation:

```text
sum(alpha_i * Q_i)
  = sum(alpha_i * P_effective_i) + (A mod n)*G
```

The prototype encoded `A` in seven 64-bit limbs, or 56 bytes for every allowed
block size. It removed the 32-byte tweak from every spend and avoided EC
operations in Flock, but the exact integer products required a large GKR
subproof:

| Proof component | 16 spends | 64 spends |
|---|---:|---:|
| scalar aggregate | 56 B | 56 B |
| u64 multiplication GKR | 76,808 B | 87,048 B |
| complete proof | 257,979 B | 315,675 B |

For 64 authorizations, proving took about 46 seconds and 12.2 GiB RSS. The
construction also replaced ordinary BIP-340 with a new recoverable signature.
Its deterministic batch coefficients and adapted CISA constructions require
formal security arguments.

Relevant commits:

| Repository | Commit | Change |
|---|---|---|
| `flock-secp` | `81208ed` | Batch private TapTweak scalars |
| `shrincs-bip/flock` | `adca031` | Add shifted-response recoverable Schnorr |
| `shrincs-bip/flock` | `e634b95` | Move EC recovery outside Flock |
| `shrincs-bip/flock` | `6b28544` | Replace public tweaks with one scalar aggregate |
| `bitcoin/flock` | `403d5077fe` | Validate hash-only Flockroot key spends |

