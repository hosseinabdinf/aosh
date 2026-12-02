use super::{BITS, Preset, Q, Word, residue};
use poulpy_hal::api::ZqModulusNew;
use rand::{CryptoRng, RngExt, distr::Uniform};

// The lifted gadget columns have norm at most sqrt(4 * RANDOM_COLS + 5).
// After projecting away their span, each remaining column has norm at most one.
const KEY_STDDEV: f64 = 64.0;

/// Finite discrete Gaussian with probability proportional to exp(-(k-center)^2/(2*stddev^2))
/// inside twelve standard deviations. This floating-point rejection sampler is for experiments.
fn gaussian(center: f64, stddev: f64, rng: &mut impl CryptoRng) -> i64 {
    let lo = (center - 12.0 * stddev).ceil() as i64;
    let hi = (center + 12.0 * stddev).floor() as i64;
    let proposal = Uniform::new_inclusive(lo, hi).unwrap();
    loop {
        let k = rng.sample(proposal);
        let z = (k as f64 - center) / stddev;
        if rng.random::<f64>() < (-0.5 * z * z).exp() {
            return k;
        }
    }
}

fn bits(values: impl IntoIterator<Item = u64>) -> Vec<i64> {
    values
        .into_iter()
        .flat_map(|x| (0..BITS).map(move |bit| ((x >> bit) & 1) as i64))
        .collect()
}

// The unimodular map (x, y) -> (x + R*y, y) transports a coset of [A0 | G]
// to the same syndrome under [A0 | G - A0*R].
fn lift(r: &[i64], tail: &[i64]) -> Vec<i64> {
    let mut column: Vec<_> = r
        .chunks_exact(tail.len())
        .map(|row| row.iter().zip(tail).map(|(a, b)| a * b).sum())
        .collect();
    column.extend_from_slice(tail);
    column
}

pub(super) struct Basis {
    columns: Vec<Vec<i64>>,
    orthogonal: Vec<Vec<f64>>,
    squared_norms: Vec<f64>,
    r: Vec<i64>,
}

pub(super) fn generate<Mod: ZqModulusNew<Word>>(preset: Preset, modulus: &Mod, rng: &mut impl CryptoRng) -> (Vec<Word>, Basis) {
    let n = preset.dimension();
    let m = preset.columns();
    let gadget_cols = preset.gadget_cols();
    let random_cols = preset.random_cols();
    let uniform = Uniform::new(0u64, Q).unwrap();
    let a: Vec<_> = (0..n * random_cols).map(|_| [rng.sample(uniform)]).collect();
    let r: Vec<i64> = (0..random_cols * gadget_cols).map(|_| rng.random_range(0..=1)).collect();
    let mut matrix = Vec::with_capacity(n * m);
    for (row_index, row) in a.chunks_exact(random_cols).enumerate() {
        matrix.extend_from_slice(row);
        for j in 0..gadget_cols {
            let mut entry = [if j / BITS == row_index { 1 << (j % BITS) } else { 0 }];
            for (i, coefficient) in row.iter().enumerate() {
                entry = modulus.zq_sub(&entry, &modulus.zq_mul(coefficient, &residue(r[i * gadget_cols + j])));
            }
            matrix.push(entry);
        }
    }

    // Each gadget block has BITS-1 binary carry relations and one relation
    // encoding q. Their determinant has magnitude q, the index of its kernel.
    let mut columns = Vec::with_capacity(m);
    for block in 0..n {
        for j in 0..BITS {
            let mut tail = vec![0; gadget_cols];
            let start = block * BITS;
            if j + 1 == BITS {
                tail[start..start + BITS].copy_from_slice(&bits([Q]));
            } else {
                tail[start + j] = 2;
                tail[start + j + 1] = -1;
            }
            columns.push(lift(&r, &tail));
        }
    }
    for j in 0..random_cols {
        let tail: Vec<_> = bits((0..n).map(|i| a[i * random_cols + j][0]))
            .into_iter()
            .map(|b| -b)
            .collect();
        let mut column = lift(&r, &tail);
        column[j] += 1;
        columns.push(column);
    }

    let mut orthogonal: Vec<Vec<f64>> = Vec::with_capacity(m);
    let mut squared_norms = Vec::with_capacity(m);
    for column in &columns {
        let mut v: Vec<_> = column.iter().map(|&x| x as f64).collect();
        for (u, norm) in orthogonal.iter().zip(&squared_norms) {
            let projection = inner(&v, u) / norm;
            for (x, y) in v.iter_mut().zip(u) {
                *x -= projection * y;
            }
        }
        squared_norms.push(inner(&v, &v));
        orthogonal.push(v);
    }
    (
        matrix,
        Basis {
            columns,
            orthogonal,
            squared_norms,
            r,
        },
    )
}

fn inner(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

impl Basis {
    pub(super) fn sample(&self, target: Vec<Word>, rng: &mut impl CryptoRng) -> Vec<i64> {
        let mut preimage = lift(&self.r, &bits(target.into_iter().map(|[x]| x)));
        // Sample a lattice vector around this particular solution, then subtract
        // it in integer arithmetic to preserve the syndrome exactly.
        for i in (0..self.columns.len()).rev() {
            let u = &self.orthogonal[i];
            let norm = self.squared_norms[i];
            let center = preimage.iter().zip(u).map(|(&x, y)| x as f64 * y).sum::<f64>() / norm;
            let coefficient = gaussian(center, KEY_STDDEV / norm.sqrt(), rng);
            for (entry, &basis_entry) in preimage.iter_mut().zip(&self.columns[i]) {
                *entry -= coefficient * basis_entry;
            }
        }
        preimage
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poulpy_cpu_portable::kernels::zq::ZqModulus;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn kernel_basis_and_volume() {
        let modulus = ZqModulus::new(&[Q]);
        let mut rng = StdRng::seed_from_u64(318);
        for preset in Preset::ALL {
            let (a, basis) = generate(preset, &modulus, &mut rng);
            for col in &basis.columns {
                for row in a.chunks_exact(preset.columns()) {
                    let product: i64 = row.iter().zip(col).map(|([x], y)| *x as i64 * y).sum();
                    assert_eq!(residue(product), [0]);
                }
            }
            let log_volume: f64 = basis.squared_norms.iter().map(|x| x.ln() / 2.0).sum();
            assert!((log_volume - preset.dimension() as f64 * (Q as f64).ln()).abs() < 1e-8);
            let (gadget, remaining) = basis.squared_norms.split_at(preset.gadget_cols());
            assert!(gadget.iter().all(|&x| x > 0.0 && x <= (4 * preset.random_cols() + 5) as f64));
            assert!(remaining.iter().all(|&x| x > 0.0 && x < 1.0 + 1e-8));
        }
    }

    #[test]
    fn shifted_gaussian_frequencies() {
        let mut rng = StdRng::seed_from_u64(123);
        let mut observed = [0; 5];
        let draws = 50_000;
        for _ in 0..draws {
            let k = gaussian(0.25, 1.0, &mut rng);
            if (-2..=2).contains(&k) {
                observed[(k + 2) as usize] += 1;
            }
        }
        let weight = |k: i32| (-0.5 * (k as f64 - 0.25).powi(2)).exp();
        let sum: f64 = (-11..=12).map(weight).sum();
        for (k, count) in (-2..=2).zip(observed) {
            let p = weight(k) / sum;
            let expectation = draws as f64 * p;
            assert!((count as f64 - expectation).abs() < 7.0 * (expectation * (1.0 - p)).sqrt());
        }
    }
}
