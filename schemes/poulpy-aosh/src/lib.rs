//! Experimental Ace of SPADE equality scheme with three benchmark presets.
//! The basis sampler uses variable-time floating-point arithmetic. Each preset carries
//! no security estimate. Supply a securely seeded RNG for every randomized operation.

//!
//! ```
//! use poulpy_aosh::setup;
//! use poulpy_cpu_portable::kernels::zq::ZqModulus;
//! use rand::{SeedableRng, rngs::StdRng};
//!
//! let mut rng = StdRng::seed_from_u64(42); // Reproducible example.
//! let (public, master) = setup::<ZqModulus<[u64; 1]>>(&mut rng);
//! let key = master.derive_key(b"owner", 2, &mut rng);
//! let ct = public.encrypt(b"owner", &[1, 2, 2], &mut rng);
//! assert_eq!(
//!     public.decrypt_matches(&key, &ct).unwrap(),
//!     [false, true, true]
//! );
//! ```

use poulpy_hal::api::ZqModulusNew;
use rand::{CryptoRng, RngExt, distr::Uniform};
use sha2::{Digest, Sha256};

mod trapdoor;

const Q: u64 = 65_537;
const BITS: usize = 17;

/// Reproducible research settings. None has a production security rating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Preset {
    Small = 1,
    Medium,
    Large,
}

impl Preset {
    pub const ALL: [Self; 3] = [Self::Small, Self::Medium, Self::Large];

    pub fn dimension(self) -> usize {
        2 * self as usize
    }
    fn random_cols(self) -> usize {
        52 * self.dimension()
    }
    fn gadget_cols(self) -> usize {
        BITS * self.dimension()
    }
    pub fn columns(self) -> usize {
        self.random_cols() + self.gadget_cols()
    }
    pub fn checks(self) -> usize {
        16 * (1 + self as usize)
    }
}
mod wire;
type Word = [u64; 1];

/// Row-major public matrix and its setup fingerprint.
pub struct PublicKey<Mod> {
    preset: Preset,
    modulus: Mod,
    matrix: Vec<Word>,
    fingerprint: [u8; 32],
}

/// Secret basis and its Gram–Schmidt data for Gaussian preimage sampling.
pub struct MasterKey {
    preset: Preset,
    basis: trapdoor::Basis,
    fingerprint: [u8; 32],
}

/// Modular representation of a short integer preimage for one owner and value.
pub struct QueryKey {
    coefficients: Vec<Word>,
    fingerprint: [u8; 32],
}

struct Check {
    bit: bool,
    scalar: Word,
    vector: Vec<Word>,
}

/// Independent bit ciphertexts, grouped by plaintext position.
pub struct Ciphertext {
    checks: Vec<Check>,
    fingerprint: [u8; 32],
}

/// Generates the matrix and a corresponding full-rank kernel basis.
pub fn setup<Mod: ZqModulusNew<Word>>(rng: &mut impl CryptoRng) -> (PublicKey<Mod>, MasterKey) {
    setup_with(Preset::Small, rng)
}

/// Generates public parameters and the curator trapdoor for a benchmark preset.
pub fn setup_with<Mod: ZqModulusNew<Word>>(preset: Preset, rng: &mut impl CryptoRng) -> (PublicKey<Mod>, MasterKey) {
    let modulus = Mod::new(&[Q]);
    let (matrix, basis) = trapdoor::generate(preset, &modulus, rng);
    let fingerprint = fingerprint(preset, &matrix);
    (
        PublicKey {
            preset,
            modulus,
            matrix,
            fingerprint,
        },
        MasterKey {
            preset,
            basis,
            fingerprint,
        },
    )
}

fn fingerprint(preset: Preset, matrix: &[Word]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"AoS/research-v1/setup");
    hash.update([preset as u8]);
    for [entry] in matrix {
        hash.update(entry.to_be_bytes());
    }
    hash.finalize().into()
}

fn identity(preset: Preset, owner: &[u8], value: u64) -> Vec<Word> {
    let mut prefix = Sha256::new();
    prefix.update(b"AoS/research-v1/identity");
    prefix.update((owner.len() as u64).to_be_bytes());
    prefix.update(owner);
    prefix.update(value.to_be_bytes());
    let mut result = vec![[0]; preset.dimension()];
    let mut index = 0;
    for counter in 0u64.. {
        let block = prefix.clone().chain_update(counter.to_be_bytes()).finalize();
        for bytes in block.chunks_exact(8) {
            let word = u64::from_be_bytes(bytes.try_into().unwrap());
            if word >= Q.wrapping_neg() % Q {
                result[index] = [word % Q];
                index += 1;
                if index == result.len() {
                    return result;
                }
            }
        }
    }
    unreachable!()
}

fn residue(value: i64) -> Word {
    [value.rem_euclid(Q as i64) as u64]
}

// Tail counts for floor(2^64 * Pr[E = k]) per sign, where E is the unit-width
// discrete Gaussian truncated to [-12, 12]. Rounding moves mass to zero.
const ERROR_TAIL: [u64; 9] = [
    5_543_778_983_169_066_792,
    1_080_206_978_517_033_874,
    84_249_442_284_977_796,
    2_496_269_293_907_839,
    27_537_383_105_367,
    112_248_854_415,
    168_599_063,
    93_215,
    18,
];

fn encryption_error(word: u64) -> i64 {
    let rank = word >> 1;
    let magnitude: i64 = ERROR_TAIL.iter().map(|&tail| i64::from(rank < tail)).sum();
    magnitude * (1 - 2 * (word & 1) as i64)
}

fn dot<Mod: ZqModulusNew<Word>>(modulus: &Mod, a: &[Word], b: &[Word]) -> Word {
    debug_assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b)
        .fold([0], |sum, (x, y)| modulus.zq_add(&sum, &modulus.zq_mul(x, y)))
}

impl MasterKey {
    /// Samples a preimage on the coset selected by the owner and unsigned 64-bit value.
    pub fn derive_key(&self, owner: &[u8], value: u64, rng: &mut impl CryptoRng) -> QueryKey {
        let coefficients = self
            .basis
            .sample(identity(self.preset, owner, value), rng)
            .into_iter()
            .map(residue)
            .collect();
        QueryKey {
            coefficients,
            fingerprint: self.fingerprint,
        }
    }
}

impl<Mod: ZqModulusNew<Word>> PublicKey<Mod> {
    /// Encrypts each position with fresh independent secrets and Gaussian errors for every check.
    pub fn encrypt(&self, owner: &[u8], values: &[u64], rng: &mut impl CryptoRng) -> Ciphertext {
        let mut checks = Vec::new();
        let uniform = Uniform::new(0u64, Q).unwrap();
        for &value in values {
            let target = identity(self.preset, owner, value);
            for _ in 0..self.preset.checks() {
                let secret: Vec<_> = (0..self.preset.dimension()).map(|_| [rng.sample(uniform)]).collect();
                let bit: bool = rng.random();
                let offset = i64::from(bit) * (Q as i64 / 2) + encryption_error(rng.random());
                let scalar = self.modulus.zq_add(&dot(&self.modulus, &target, &secret), &residue(offset));
                let mut vector: Vec<_> = (0..self.preset.columns())
                    .map(|_| residue(encryption_error(rng.random())))
                    .collect();
                for (row, s) in self.matrix.chunks_exact(self.preset.columns()).zip(&secret) {
                    for (dst, a) in vector.iter_mut().zip(row) {
                        *dst = self.modulus.zq_add(dst, &self.modulus.zq_mul(a, s));
                    }
                }
                checks.push(Check { bit, scalar, vector });
            }
        }
        Ciphertext {
            checks,
            fingerprint: self.fingerprint,
        }
    }

    /// Returns one bit per position, or an error when the inputs belong to different setups.
    pub fn decrypt_matches(&self, key: &QueryKey, ciphertext: &Ciphertext) -> Result<Vec<bool>, &'static str> {
        self.decrypt_observed(key, ciphertext, |_, _, _, _, _, _| {})
    }

    /// Reports each check to a local holder of the query key for teaching and diagnostics.
    /// Callback arguments are position, check index, scalar, residual, public bit and decoded bit.
    pub fn decrypt_observed(
        &self,
        key: &QueryKey,
        ciphertext: &Ciphertext,
        mut observe: impl FnMut(usize, usize, u64, u64, bool, bool),
    ) -> Result<Vec<bool>, &'static str> {
        if self.fingerprint != key.fingerprint || self.fingerprint != ciphertext.fingerprint {
            return Err("AoS setup mismatch");
        }
        Ok(ciphertext
            .checks
            .chunks_exact(self.preset.checks())
            .enumerate()
            .map(|(index, position)| {
                position.iter().enumerate().fold(true, |matched, (j, check)| {
                    let [r] = self
                        .modulus
                        .zq_sub(&check.scalar, &dot(&self.modulus, &check.vector, &key.coefficients));
                    let bit = decode(r);
                    observe(index, j, check.scalar[0], r, check.bit, bit);
                    matched & (bit == check.bit)
                })
            })
            .collect())
    }
}

// Compare circular distances to 0 and floor(q/2). Ties decode to zero.
fn decode(r: u64) -> bool {
    r.abs_diff(Q / 2) < r.min(Q - r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use poulpy_cpu_portable::kernels::zq::ZqModulus;
    use rand::{SeedableRng, rngs::StdRng};

    type Portable = ZqModulus<Word>;

    #[test]
    fn preimages_and_position_masks() {
        let mut rng = StdRng::seed_from_u64(421);
        let (public, master) = setup::<Portable>(&mut rng);
        let values = [0, u64::MAX, 7, 0];
        let ciphertext = public.encrypt(b"alice", &values, &mut rng);
        for (owner, value) in [(b"alice".as_slice(), 0), (b"alice", u64::MAX), (b"alice", 8), (b"bob", 0)] {
            let key = master.derive_key(owner, value, &mut rng);
            // Independent integer calculation of A*dk checks the basis lift and signed reduction.
            for (row, [target]) in public
                .matrix
                .chunks_exact(public.preset.columns())
                .zip(identity(public.preset, owner, value))
            {
                let sum: u64 = row.iter().zip(&key.coefficients).map(|(a, d)| a[0] * d[0]).sum();
                assert_eq!(sum % Q, target);
            }
            let expected = values.map(|x| owner == b"alice" && x == value);
            assert_eq!(public.decrypt_matches(&key, &ciphertext).unwrap(), expected);
        }
        let key = master.derive_key(b"alice", 0, &mut rng);
        assert!(
            public
                .decrypt_matches(&key, &public.encrypt(b"alice", &[], &mut rng))
                .unwrap()
                .is_empty()
        );
        let (other, other_master) = setup::<Portable>(&mut rng);
        assert!(other.decrypt_matches(&key, &ciphertext).is_err());
        assert!(
            public
                .decrypt_matches(&other_master.derive_key(b"alice", 0, &mut rng), &ciphertext)
                .is_err()
        );
    }

    #[test]
    fn portable_encryption_and_residuals_agree_with_reference() {
        use dashu_int::UBig;
        use poulpy_cpu_oracle::ZqModulusOracle;
        use poulpy_hal::api::{ZqAdd, ZqMul, ZqSub};
        let oracle = ZqModulusOracle::new(&UBig::from(Q));
        let mut rng = StdRng::seed_from_u64(700);
        let (public, master) = setup::<Portable>(&mut rng);
        let key = master.derive_key(b"owner", 1, &mut rng);
        let mut replay = StdRng::seed_from_u64(701);
        let ciphertext = public.encrypt(b"owner", &[1, 2], &mut StdRng::seed_from_u64(701));
        let uniform = Uniform::new(0u64, Q).unwrap();
        let secret: Vec<u64> = (0..public.preset.dimension()).map(|_| replay.sample(uniform)).collect();
        let bit: bool = replay.random();
        let scalar_noise = encryption_error(replay.random());
        let first = &ciphertext.checks[0];
        assert_eq!(first.bit, bit);
        let modulus_dot = |terms: Vec<u64>, noise: i64| {
            let sum = terms.into_iter().zip(&secret).fold(noise, |sum, (a, s)| sum + (a * s) as i64);
            UBig::from(sum.rem_euclid(Q as i64) as u64)
        };
        assert_eq!(
            UBig::from(first.scalar[0]),
            modulus_dot(
                identity(public.preset, b"owner", 1)
                    .into_iter()
                    .map(|[value]| value)
                    .collect(),
                scalar_noise + i64::from(bit) * (Q as i64 / 2)
            )
        );
        for (column, &[actual]) in first.vector.iter().enumerate() {
            let coefficients = public
                .matrix
                .chunks_exact(public.preset.columns())
                .map(|row| row[column][0])
                .collect();
            let error = encryption_error(replay.random());
            assert_eq!(UBig::from(actual), modulus_dot(coefficients, error));
        }
        for check in &ciphertext.checks {
            let sum = check
                .vector
                .iter()
                .zip(&key.coefficients)
                .fold(UBig::ZERO, |sum, ([a], [b])| {
                    oracle.zq_add(&sum, &oracle.zq_mul(&UBig::from(*a), &UBig::from(*b)))
                });
            let expected = oracle.zq_sub(&UBig::from(check.scalar[0]), &sum);
            let actual = public
                .modulus
                .zq_sub(&check.scalar, &dot(&public.modulus, &check.vector, &key.coefficients));
            assert_eq!(UBig::from(actual[0]), expected);
        }
    }

    #[test]
    fn short_check_strings_have_measurable_false_matches() {
        use poulpy_hal::api::ZqSub;
        let mut rng = StdRng::seed_from_u64(7482);
        let (public, master) = setup::<Portable>(&mut rng);
        let key = master.derive_key(b"user", 0, &mut rng);
        let ciphertext = public.encrypt(b"user", &[1; 16], &mut rng);
        let pairs = ciphertext.checks.chunks_exact(2);
        let count = pairs.len();
        let hits = pairs
            .filter(|pair| {
                pair.iter().all(|c| {
                    let [r] = public
                        .modulus
                        .zq_sub(&c.scalar, &dot(&public.modulus, &c.vector, &key.coefficients));
                    decode(r) == c.bit
                })
            })
            .count();
        let expected = count as f64 / 4.0;
        assert!((hits as f64 - expected).abs() < 6.0 * (expected * 0.75).sqrt());
    }

    #[test]
    fn canonical_owner_value_hash() {
        assert_eq!(identity(Preset::Small, b"alice", 7), [[12465], [44001]]);
        assert_ne!(identity(Preset::Small, b"alice", 7), identity(Preset::Small, b"alice\0", 7));
    }

    #[test]
    fn decoding_boundary() {
        assert!(!decode(0));
        assert!(!decode(16_384));
        assert!(decode(16_385));
        assert!(decode(49_152));
        assert!(!decode(49_153));
        assert!(!decode(Q - 1));
    }

    #[test]
    fn odd_modulus_decoder_partition() {
        let ones = (0..Q).filter(|&value| decode(value)).count() as u64;
        assert_eq!(ones, (Q - 1) / 2);
        assert_eq!(Q - ones, Q.div_ceil(2));
    }

    #[test]
    fn encryption_error_table_boundaries_and_sign() {
        for (index, &tail) in ERROR_TAIL.iter().enumerate() {
            let magnitude = index as i64;
            assert_eq!(encryption_error(tail << 1), magnitude);
            assert_eq!(encryption_error((tail - 1) << 1), magnitude + 1);
            assert_eq!(encryption_error(((tail - 1) << 1) | 1), -magnitude - 1);
        }
        assert_eq!(encryption_error(0), 9);
        assert_eq!(encryption_error(u64::MAX), 0);
    }

    #[test]
    fn matching_residuals_at_the_decoder_margin() {
        let margin = (Q / 2) as i64 / 2 - 1;
        for bit in [false, true] {
            let encoded = i64::from(bit) * (Q / 2) as i64;
            for noise in [-margin, margin] {
                assert_eq!(decode(residue(encoded + noise)[0]), bit);
            }
        }
        assert!(!decode(residue((Q / 2) as i64 - margin - 1)[0]));
    }

    #[test]
    fn colliding_identities_survive_all_check_bits() {
        let mut rng = StdRng::seed_from_u64(711);
        let (public, master) = setup::<Portable>(&mut rng);
        // Fixed collision in the two-residue Small identity space.
        let (first, second) = (4_922, 13_460);
        assert_eq!(
            identity(Preset::Small, b"alice", first),
            identity(Preset::Small, b"alice", second)
        );
        let key = master.derive_key(b"alice", first, &mut rng);
        let ciphertext = public.encrypt(b"alice", &[first, second], &mut rng);
        assert_eq!(public.decrypt_matches(&key, &ciphertext).unwrap(), [true, true]);
    }
}
