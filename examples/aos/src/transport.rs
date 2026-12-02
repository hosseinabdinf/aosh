//! The example provisions verification and encapsulation keys out of band.
use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use fips203::{
    ml_kem_768 as kem,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use fips204::{
    ml_dsa_65 as dsa,
    traits::{Signer, Verifier},
};

const CONTEXT: &[u8] = b"Poulpy-AoS-protocol-v1";
const HEADER: usize = 19;
const LIMIT: usize = 16 << 20;
pub(crate) const SEALED_OVERHEAD: usize = kem::CT_LEN + 16;
pub const CURATOR: u8 = 0;

#[derive(Clone)]
pub struct Contact {
    verify: dsa::PublicKey,
    encaps: kem::EncapsKey,
}

pub struct Party {
    pub id: u8,
    sign: dsa::PrivateKey,
    decaps: kem::DecapsKey,
    pub contact: Contact,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub kind: u8,
    pub from: u8,
    pub to: u8,
    pub request: u64,
    pub time: u64,
}

impl Header {
    pub fn bytes(self) -> [u8; HEADER] {
        let mut out = [0; HEADER];
        out[..3].copy_from_slice(&[self.kind, self.from, self.to]);
        out[3..11].copy_from_slice(&self.request.to_be_bytes());
        out[11..].copy_from_slice(&self.time.to_be_bytes());
        out
    }
    pub fn response(self, kind: u8) -> Self {
        Self {
            kind,
            from: self.to,
            to: self.from,
            ..self
        }
    }
}
impl Party {
    pub fn new(id: u8) -> Result<Self> {
        let (verify, sign) = dsa::try_keygen().map_err(anyhow::Error::msg)?;
        let (encaps, decaps) = kem::KG::try_keygen().map_err(anyhow::Error::msg)?;
        Ok(Self {
            id,
            sign,
            decaps,
            contact: Contact { verify, encaps },
        })
    }
    pub fn sign(&self, h: Header, body: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            h.from == self.id && body.len() <= LIMIT - HEADER - dsa::SIG_LEN,
            "invalid outgoing message"
        );
        let mut out = h.bytes().to_vec();
        out.extend_from_slice(body);
        let sig = self.sign.try_sign(&out, CONTEXT).map_err(anyhow::Error::msg)?;
        out.extend_from_slice(&sig);
        Ok(out)
    }
    pub fn open(&self, h: Header, body: &[u8]) -> Result<Vec<u8>> {
        ensure!(h.to == self.id && body.len() >= SEALED_OVERHEAD, "invalid sealed message");
        let (ct, rest) = body.split_at(kem::CT_LEN);
        let ct = kem::CipherText::try_from_bytes(ct.try_into()?).map_err(anyhow::Error::msg)?;
        let key = self.decaps.try_decaps(&ct).map_err(anyhow::Error::msg)?.into_bytes();
        ChaCha20Poly1305::new((&key).into())
            .decrypt(
                &Default::default(),
                Payload {
                    msg: rest,
                    aad: &h.bytes(),
                },
            )
            .map_err(|_| anyhow!("invalid sealed payload"))
    }
}
impl Contact {
    pub fn seal(&self, h: Header, body: &[u8]) -> Result<Vec<u8>> {
        let (key, ct) = self.encaps.try_encaps().map_err(anyhow::Error::msg)?;
        seal_payload(h, body, key, ct)
    }
    pub fn verify<'a>(&self, packet: &'a [u8], now: u64) -> Result<(Header, &'a [u8])> {
        ensure!((HEADER + dsa::SIG_LEN..=LIMIT).contains(&packet.len()), "invalid packet size");
        let (signed, sig) = packet.split_at(packet.len() - dsa::SIG_LEN);
        ensure!(self.verify.verify(signed, sig.try_into()?, CONTEXT), "invalid signature");
        let h = Header {
            kind: signed[0],
            from: signed[1],
            to: signed[2],
            request: u64::from_be_bytes(signed[3..11].try_into()?),
            time: u64::from_be_bytes(signed[11..19].try_into()?),
        };
        ensure!(h.time.abs_diff(now) <= 60, "stale message");
        Ok((h, &signed[HEADER..]))
    }
    pub fn response<'a>(&self, packet: &'a [u8], expected: Header, now: u64) -> Result<&'a [u8]> {
        let (h, data) = self.verify(packet, now)?;
        ensure!(h == expected, "unexpected response");
        Ok(data)
    }
}

fn seal_payload(h: Header, body: &[u8], key: fips203::SharedSecretKey, ct: kem::CipherText) -> Result<Vec<u8>> {
    // One fresh encapsulation produces one AEAD key for exactly one payload.
    let sealed = ChaCha20Poly1305::new((&key.into_bytes()).into())
        .encrypt(
            &Default::default(),
            Payload {
                msg: body,
                aad: &h.bytes(),
            },
        )
        .map_err(|_| anyhow!("sealing failed"))?;
    let mut out = ct.into_bytes().to_vec();
    out.extend_from_slice(&sealed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::KeyGen as _;

    #[test]
    fn signed_and_sealed_transport_vector() -> Result<()> {
        let header = Header {
            kind: 3,
            from: 0,
            to: 2,
            request: 42,
            time: 100,
        };
        assert_eq!(header.bytes(), [3, 0, 2, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 100]);

        let (verify, sign) = dsa::KG::keygen_from_seed(&[1; 32]);
        let (encaps, decaps) = kem::KG::keygen_from_seed([2; 32], [3; 32]);
        let (key, ct) = encaps.encaps_from_seed(&[4; 32]);
        let sealed = seal_payload(header, b"AoS fixture", key, ct)?;
        assert_eq!(
            &sealed[kem::CT_LEN..],
            &[
                11, 54, 59, 136, 89, 101, 103, 35, 186, 81, 11, 248, 18, 21, 4, 199, 255, 185, 21, 188, 192, 47, 115, 126, 138,
                135, 61
            ]
        );

        let mut packet = header.bytes().to_vec();
        packet.extend_from_slice(&sealed);
        let signature = sign
            .try_sign_with_seed(&[5; 32], &packet, b"Poulpy-AoS-protocol-v1")
            .map_err(anyhow::Error::msg)?;
        packet.extend_from_slice(&signature);
        let sender = Contact {
            verify,
            encaps: encaps.clone(),
        };
        let recipient = Party {
            id: 2,
            sign,
            decaps,
            contact: Contact {
                verify: sender.verify.clone(),
                encaps,
            },
        };
        let payload = sender.response(&packet, header, 100)?;
        assert_eq!(recipient.open(header, payload)?, b"AoS fixture");
        assert!(recipient.open(Header { request: 43, ..header }, payload).is_err());
        packet[HEADER] ^= 1;
        assert!(sender.verify(&packet, 100).is_err());
        Ok(())
    }

    #[test]
    fn packet_size_limits_are_checked_before_signature() -> Result<()> {
        let party = Party::new(1)?;
        for size in [HEADER + dsa::SIG_LEN - 1, LIMIT + 1] {
            assert_eq!(
                party.contact.verify(&vec![0; size], 0).unwrap_err().to_string(),
                "invalid packet size"
            );
        }
        let request = Header {
            kind: 0,
            from: 1,
            to: CURATOR,
            request: 0,
            time: 0,
        };
        assert!(party.sign(request, &vec![0; LIMIT - HEADER - dsa::SIG_LEN + 1]).is_err());
        Ok(())
    }
}
