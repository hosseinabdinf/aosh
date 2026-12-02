//! Versioned big-endian encodings. Validate shape and canonical residues before allocation.
use super::*;

fn word(bytes: &[u8]) -> Result<Word, &'static str> {
    let w = u32::from_be_bytes(bytes.try_into().map_err(|_| "invalid residue length")?) as u64;
    if w < Q { Ok([w]) } else { Err("noncanonical residue") }
}
fn words(bytes: &[u8]) -> Result<Vec<Word>, &'static str> {
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid residue length");
    }
    bytes.chunks_exact(4).map(word).collect()
}
fn write_words(out: &mut Vec<u8>, values: &[Word]) {
    for [w] in values {
        out.extend_from_slice(&(*w as u32).to_be_bytes());
    }
}

impl<Mod: ZqModulusNew<Word>> PublicKey<Mod> {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = b"AOP1".to_vec();
        out.push(self.preset as u8);
        write_words(&mut out, &self.matrix);
        out
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let (tag, body) = bytes
            .strip_prefix(b"AOP1")
            .and_then(|b| b.split_first())
            .ok_or("invalid public key")?;
        let preset = Preset::ALL.into_iter().find(|p| *p as u8 == *tag).ok_or("unknown preset")?;
        if body.len() != 4 * preset.columns() * preset.dimension() {
            return Err("invalid matrix length");
        }
        let matrix = words(body)?;
        Ok(Self {
            modulus: Mod::new(&[Q]),
            fingerprint: fingerprint(preset, &matrix),
            matrix,
            preset,
        })
    }
    fn body<'a>(&self, bytes: &'a [u8], magic: &[u8]) -> Result<&'a [u8], &'static str> {
        bytes
            .strip_prefix(magic)
            .and_then(|b| b.strip_prefix(&self.fingerprint[..]))
            .ok_or("invalid type, version or setup")
    }
    pub fn read_query_key(&self, bytes: &[u8]) -> Result<QueryKey, &'static str> {
        let body = self.body(bytes, b"AOQ1")?;
        if body.len() != self.preset.columns() * 4 {
            return Err("invalid query key length");
        }
        Ok(QueryKey {
            coefficients: words(body)?,
            fingerprint: self.fingerprint,
        })
    }
    pub fn read_ciphertext(&self, bytes: &[u8]) -> Result<Ciphertext, &'static str> {
        let body = self.body(bytes, b"AOC1")?;
        let (count, body) = body.split_at_checked(8).ok_or("truncated check count")?;
        let count = u64::from_be_bytes(count.try_into().unwrap());
        let size = 1 + 4 * (1 + self.preset.columns());
        if !body.len().is_multiple_of(size * self.preset.checks()) || count != (body.len() / size) as u64 {
            return Err("invalid ciphertext length");
        }
        let checks = body
            .chunks_exact(size)
            .map(|chunk| {
                let bit = match chunk[0] {
                    0 => false,
                    1 => true,
                    _ => return Err("invalid check bit"),
                };
                Ok(Check {
                    bit,
                    scalar: word(&chunk[1..5])?,
                    vector: words(&chunk[5..])?,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Ciphertext {
            checks,
            fingerprint: self.fingerprint,
        })
    }
}
impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = b"AOC1".to_vec();
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&(self.checks.len() as u64).to_be_bytes());
        for c in &self.checks {
            out.push(c.bit as u8);
            write_words(&mut out, std::slice::from_ref(&c.scalar));
            write_words(&mut out, &c.vector);
        }
        out
    }
}
impl QueryKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = b"AOQ1".to_vec();
        out.extend_from_slice(&self.fingerprint);
        write_words(&mut out, &self.coefficients);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poulpy_cpu_portable::kernels::zq::ZqModulus;
    use rand::{SeedableRng, rngs::StdRng};
    type Portable = ZqModulus<Word>;

    #[test]
    fn all_presets_cross_the_wire() {
        let mut rng = StdRng::seed_from_u64(234);
        for preset in Preset::ALL {
            let (pk, master) = setup_with::<Portable>(preset, &mut rng);
            let restored = PublicKey::<Portable>::from_bytes(&pk.to_bytes()).unwrap();
            let key = master.derive_key(b"a", 7, &mut rng);
            let ct = pk.encrypt(b"a", &[7, 0, 7, u64::MAX], &mut rng).to_bytes();
            let restored_key = restored.read_query_key(&key.to_bytes()).unwrap();
            assert_eq!(
                restored
                    .decrypt_matches(&restored_key, &restored.read_ciphertext(&ct).unwrap())
                    .unwrap(),
                [true, false, true, false]
            );
            let mut bad = ct.clone();
            bad[44] = 2;
            assert!(restored.read_ciphertext(&bad).is_err());
            bad[44] = 0;
            bad[45..49].copy_from_slice(&(Q as u32).to_be_bytes());
            assert!(restored.read_ciphertext(&bad).is_err());
            assert!(restored.read_ciphertext(&ct[..44]).is_err());
            assert!(restored.read_ciphertext(&ct[..ct.len() - 1]).is_err());
            let mut bad_key = key.to_bytes();
            bad_key[7] ^= 1;
            assert!(restored.read_query_key(&bad_key).is_err());
            let mut bad_pk = pk.to_bytes();
            bad_pk[4] = 99;
            assert!(PublicKey::<Portable>::from_bytes(&bad_pk).is_err());
        }
    }
}
