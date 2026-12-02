# AoS correctness, sampling and privacy

This analysis covers the owner/value equality construction with independent public check bits. It distinguishes the implemented encryption distribution from the exact-arithmetic model of key generation. All three presets are for research.

## 1. Whole-vector correctness

Let `q = 65537`, `Δ = floor(q/2) = 32768`, and `ell` be the checks per position. A check encrypts a uniform bit `b` using fresh independent `s, e₀, e`. With target `u` and an honest query key `d` for target `v = A d mod q`, the residual is

```text
r = Δ b + (u − v)ᵀ s + e₀ − eᵀ d  mod q.
```

The decoder returns one for residues 16385 through 49152 inclusive. For a wrong identity with `u ≠ v`, the inner product with uniform `s` is uniform in the prime field and independent of the bit and errors. The conditional pass probabilities are 32769/65537 for a public zero and 32768/65537 for a public one. Averaging over the bit gives exactly 1/2, and fresh checks give exactly `2^-ell` per wrong position. All statements about random draws here use independent uniform RNG words. [Decoder and encryption](src/lib.rs)

For a matching identity, take the centered integer representatives of the coefficients of `d`. Any integer noise `e₀ − eᵀd` with magnitude below 16384 decodes correctly for both bits. The implemented centered error distribution has the following moment bound for any real `t`.

- The untruncated centered discrete Gaussian with width 1 satisfies `E[exp(tE)] ≤ exp(t²/2)`. Completing the square gives that exponential factor times the ratio of a shifted Gaussian sum to its centered sum. The centered sum is maximal by the Poisson formula, whose Fourier coefficients are positive.
- Truncating to `|E| ≤ 12` and rounding each nonzero signed probability down, with the remaining mass moved to zero, can only decrease `E[cosh(tE)]`. The table distribution is symmetric, so this is also its exponential moment.

Independence gives a subgaussian variance proxy of `1 + ||d||₂²` for the matching residual noise. A two-sided Chernoff bound gives

```text
p_decode(d) ≤ min(1, 2 exp(−16384² / (2 (1 + ||d||₂²)))).
```

For one fixed query and an honest vector with `N_match` matching positions and `N_wrong` other positions, bound whole-vector failure by

```text
Pr[identity hash collision]
  + N_wrong × 2^(−ell)
  + N_match × ell × p_decode(d).
```

The last term is conditional on the issued key. For randomized issuance average it over the key law, or upper-bound it using a norm threshold and add the probability of exceeding that threshold. For inputs fixed independently of a uniform random oracle, `T` distinct wrong identities have collision probability at most `T/q^n`. Repeated values do not increase `T`. For adaptive selection among at most `H` distinct oracle inputs, the probability of any collision is bounded by `H(H−1)/(2q^n)`. The fixed SHA-256 implementation carries no unconditional collision probability for already chosen values. The Small-preset regression fixture demonstrates a real collision and a resulting false match.

## 2. Sampler analysis

### Centered errors used in encryption

Encryption takes one uniform `u64` per error. Its low bit chooses the sign, and the remaining bits select the magnitude using integer tail counts. For each nonzero `k` in `[-12,12]`, the table gives probability `floor(2^64 exp(−k²/2)/Z)/2^64`, where `Z` normalizes the truncated Gaussian. This gives distance less than `24/2^64` from the truncated law. Compared with the untruncated unit-width law, add the omitted tail `Pr[|E|>12]`. [Table and boundary tests](src/lib.rs)

The table can be reproduced and its integer boundaries certified using rational arithmetic. The even Taylor partial sum encloses the exponential with the next odd sum once the terms decrease.

```python
from fractions import Fraction

def interval(k):
    x = Fraction(k * k, 2)
    term = total = Fraction(1)
    for j in range(1, 513):
        term *= -x / j
        total += term
    return total - term * x / 513, total

bounds = [interval(k) for k in range(1, 13)]
z_lo = 1 + 2 * sum(lo for lo, _ in bounds)
z_hi = 1 + 2 * sum(hi for _, hi in bounds)
counts = []
for lo, hi in bounds:
    lower = (lo * 2**64) // z_hi
    upper = (hi * 2**64) // z_lo
    assert lower == upper
    counts.append(lower)
print([tail for i in range(len(counts)) if (tail := sum(counts[i:]))])
```

### Shifted preimage sampler in exact arithmetic

Let `k = 52n` be the random columns and `g = 17n` the gadget columns. The basis uses integer lifts `(x,y) ↦ (x + R y,y)` from the kernel of `[A₀ | G]`. This map is unimodular. Each gadget block has a kernel basis of determinant magnitude `q` consisting of binary carry relations and the binary expansion of `q`. Appending the lifted columns with leading unit vectors produces the full kernel lattice of index `q^n`. [Basis construction](src/trapdoor.rs)

The gadget carry vectors have squared norm at most `4k + 5`. The lifted gadget span contains all `(R y,y)`, so each remaining basis vector has Gram–Schmidt norm at most one after projecting away that span. With key Gaussian width `σ = 64` in the standard-deviation convention, each one-dimensional width `t` in backward sampling is at least `t_min = 64/sqrt(4k+5)`. This is the Gram–Schmidt sampler of GPV expressed with Gaussian weight `exp(−x²/(2σ²))`. [Gentry, Peikert and Vaikuntanathan](https://www.mit.edu/~vinodv/papers/trapcvp.pdf)

Set `z = exp(−2π² t_min²)` and `δ = 2z/(1−z)`. The Poisson formula bounds any shifted one-dimensional normalizer between `sqrt(2π)t(1−δ)` and `sqrt(2π)t(1+δ)`. In exact untruncated backward sampling the exponents combine by orthogonality into the squared norm of the resulting coset vector. The path-dependent normalizers vary by at most `((1+δ)/(1−δ))^m` across paths. Thus a conservative distance to the normalized coset Gaussian is `((1+δ)/(1−δ))^m − 1`. The bound plus truncation is below 1.6e-25 per key across the three presets in exact arithmetic. The two omitted tails beyond `12t` have unnormalized mass at most `2 exp(−72)(1 + t/12)`, by bounding the first term and the integral on each side. Truncation adds at most `mτ`, where `τ = 2 exp(−72)(1/t_min + 1/12)/(sqrt(2π)(1−δ))`.

A separate exact-arithmetic bound gives an unconditional correctness estimate. For `a>1`, each normalized orthogonal coordinate has a conditional squared moment generating function bounded by `(1−2λ)^−1/2 (1+δ)/(1−δ)` at `0<λ<1/2`. This follows from replacing its Gaussian width `t` with `t/sqrt(1−2λ)` in the numerator. The truncation only decreases the moment. Multiplying the conditional bounds and taking `λ=(1−1/a)/2` gives

```text
Pr[||d||₂² > a m σ²] ≤ ((1+δ)/(1−δ))^m exp(−m(a−1−ln(a))/2).
```

Centering coefficients modulo `q` can only decrease this norm. For illustration, at `a=2` and up to 1,024 positions, the bounds below use the implemented centered error law, exact-arithmetic backward key generation and fixed inputs in a uniform random oracle. Each entry is rounded up. Summing a row gives a conservative whole-vector bound in that model. The same 1,024 positions are used to cap each term.

| Preset | Hash collisions | Wrong checks with distinct targets | Key norm tail | Matching decode with norm below threshold |
| --- | ---: | ---: | ---: | ---: |
| Small | 2.385e-7 | 2.385e-7 | 6.379e-10 | 1.800e-47 |
| Medium | 5.551e-17 | 3.638e-12 | 4.070e-19 | 1.629e-21 |
| Large | 1.293e-26 | 5.552e-17 | 2.596e-28 | 8.519e-13 |

### Remaining difference in the floating-point key sampler

The implementation uses floating-point Gram–Schmidt vectors, shifted Gaussian centers, and rejection tests. The rejection draw is on the grid `j/2^53`, so for a represented acceptance probability `p` in `[0,1]`, the effective probability is `ceil(2^53 p)/2^53`. At fixed exact centers and widths with exact exponentials this adds less than `2^-53` per weight. The distance between normalized finite distributions is bounded by the sum of absolute changes in weights divided by the original normalizer. For the exact centers and widths above, the support has at most `24t+1` points and the truncated normalizer is at least `sqrt(2π)t(1−δ)(1−τ)`. The grid error alone is therefore below `10m/2^53` across a key, or 4.6e-13 at the largest preset. This isolates grid rounding from errors in support endpoints, exponentials, centers and basis orthogonality. [Shifted sampler](src/trapdoor.rs)

An end-to-end certified floating-point distance and a timing-independent key sampler remain open. The norm-tail table applies to the exact-arithmetic model. The conditional bound using a realized honest key applies to the centered table error law without assuming a key distribution. To promote the unconditional table to an implementation guarantee, bound the shifted sampler's total statistical error and add it once per key used in the estimate.

## 3. Selective recipient privacy for the model

Consider a classical random oracle, honest public parameters, private key issuance with **one sampled key per identity**, and a chosen-plaintext challenge with same-owner, same-length vectors fixed before setup. A permitted extraction must have an identical equality mask on both vectors. The game exposes scheme public data and the ciphertext, including all check bits. The example transport has a different view because the access request publicly names the owner and query value.

**Simulation terms.** For uniform `A₀`, the maps `r ↦ A₀r` are a universal hash family on binary vectors. The leftover hash bound per random gadget column is `(1/2)sqrt(q^n/2^k)`. Condition on the shared `A₀` and replace the independent columns of `R` one at a time. This gives matrix distance at most `δ_A = (g/2)sqrt(q^n/2^k)`. The fixed shift by `G` preserves uniformity. Condition on the public matrix after exchanging all real key samples for ideal conditional coset Gaussian keys. Extend the conditional sampler arbitrarily at impossible syndromes for matrices outside the real setup distribution. [Binary gadget trapdoors](https://web.eecs.umich.edu/~cpeikert/pubs/efftrap.pdf)

For a programmable identity, sample `x` from the width-64 integer Gaussian over `Z^m` on its first oracle encounter and answer `u = Ax mod q`. Cache `x` and return it for any permitted extraction. Conditional on the syndrome, this is the ideal coset Gaussian. With uniform `A`, the leftover hash distance for each programmed entry is at most `δ_prog = (1/2)sqrt(q^n/128^m)`. Indeed, each residue of a width-64 one-dimensional Gaussian has probability less than `1/128`. Its normalizer is at least `sqrt(2π)·64` by Poisson summation, and its residue weight is at most `1 + 2 sum_{j≥1} exp(−((j−1/2)q)²/(2·64²)) < 1.001`. Independence bounds the collision probability of the reduced vector by `128^-m`. Reuse the same per-matrix programming distance for every new oracle entry and average over `A`. Repeated oracle calls or extractions reuse the cached answer. [GPV preimage sampling and oracle programming](https://www.mit.edu/~vinodv/papers/trapcvp.pdf)

**Hybrid on differing positions.** Let `D` be the number of differing coordinates. Any identity occurring at a differing position on either side is forbidden for extraction because its mask differs there. This includes identities appearing at several positions. Leave their hash outputs uniformly random. For one check under such an identity, embed an LWE instance on the `m+1` columns `[A | u]`, using the first `m` output coordinates for `c₁` and the last for `c₀` after adding the public shift `Δ b`. Publish a fresh independent bit in both branches. A uniform last coordinate stays uniform under the shift. Other checks under the same identity can be sampled normally from public data with fresh secrets, so no extra challenge column is needed for repeated occurrences. Replace every check at differing coordinates with uniform in each challenge branch. The two middle distributions are identical, including public bits and the real checks at unchanged coordinates.

For advantage defined as the absolute difference in acceptance probabilities, a bound is

```text
2(δ_A + H δ_prog + K δ_key) + 2 D ell ε_LWE.
```

Here `H` bounds new programmable oracle entries, `K` bounds distinct issued keys, `δ_key` is the distance from the relevant issuance sampler to its coset Gaussian, and `ε_LWE` is the distinguishing advantage for one decisional LWE sample of width `m+1` with the **actual centered error distribution**. In the exact-arithmetic model, use the normalizer and truncation bounds above for `δ_key`.

The argument covers the example's cached issuance rule at the scheme layer. The low-level API can generate multiple independent preimages of one identity. That mode needs a simulator for repeated fresh extraction, which a cached programmed preimage does not provide. Adaptive challenge selection, quantum oracle access, finite-precision key sampling, concrete LWE hardness for any proposed deployment preset, and an independent transport review remain separate tasks.
