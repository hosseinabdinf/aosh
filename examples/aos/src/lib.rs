//! In-process AoS protocol. Every exchange crosses a signed byte-message boundary.
use anyhow::{Result, anyhow, bail, ensure};
use poulpy_aosh::{MasterKey, Preset, PublicKey, setup_with};
use poulpy_cpu_portable::kernels::zq::ZqModulus;
use std::collections::{HashMap, HashSet};
pub mod transport;
use transport::{CURATOR, Contact, Header, Party, SEALED_OVERHEAD};

pub type Public = PublicKey<ZqModulus<[u64; 1]>>;
pub const REGISTER: u8 = 0;
pub const PARAMETERS: u8 = 1;
pub const REQUEST_KEY: u8 = 2;
pub const ISSUE: u8 = 3;
pub const UPLOAD: u8 = 4;
pub const ACCESS: u8 = 5;
pub const RECORD: u8 = 6;

pub enum Trace<'a> {
    Wire(u8, &'a [u8]),
    Encrypted(usize),
    Check {
        position: usize,
        check: usize,
        scalar: u64,
        residual: u64,
        public: bool,
        decoded: bool,
    },
}

pub struct Curator {
    observe: Option<fn(Trace<'_>)>,
    party: Party,
    public: Public,
    master: MasterKey,
    owners: HashMap<u8, Contact>,
    users: HashMap<u8, Contact>,
    identifiers: HashMap<u8, Vec<u8>>,
    permissions: HashSet<(u8, u8, u64)>,
    record_access: HashSet<(u8, u8, u64)>,
    quota: HashMap<u8, usize>,
    issued: HashMap<(u8, u64), Vec<u8>>,
    records: HashMap<(u8, u64), Vec<u8>>,
    last_request: HashMap<u8, u64>,
}
impl Curator {
    pub fn new(preset: Preset) -> Result<Self> {
        let (public, master) = setup_with(preset, &mut rand::rng());
        Ok(Self {
            observe: None,
            party: Party::new(CURATOR)?,
            public,
            master,
            owners: HashMap::new(),
            users: HashMap::new(),
            identifiers: HashMap::new(),
            permissions: HashSet::new(),
            record_access: HashSet::new(),
            quota: HashMap::new(),
            issued: HashMap::new(),
            records: HashMap::new(),
            last_request: HashMap::new(),
        })
    }
    pub fn contact(&self) -> &Contact {
        &self.party.contact
    }
    pub fn enroll(&mut self, id: u8, contact: &Contact, user_quota: Option<usize>) -> Result<()> {
        ensure!(
            id != CURATOR && !self.users.contains_key(&id) && !self.owners.contains_key(&id),
            "duplicate principal"
        );
        if let Some(q) = user_quota {
            self.users.insert(id, contact.clone());
            self.quota.insert(id, q);
        } else {
            self.owners.insert(id, contact.clone());
        }
        Ok(())
    }
    pub fn grant(&mut self, user: u8, owner: u8, value: u64) -> Result<()> {
        ensure!(
            self.users.contains_key(&user) && self.owners.contains_key(&owner),
            "unknown principal"
        );
        self.permissions.insert((user, owner, value));
        Ok(())
    }

    pub fn grant_record(&mut self, user: u8, owner: u8, record: u64) -> Result<()> {
        ensure!(
            self.users.contains_key(&user) && self.owners.contains_key(&owner),
            "unknown principal"
        );
        self.record_access.insert((user, owner, record));
        Ok(())
    }
    /// Check signature and policy before updating any request, quota or record state.
    pub fn receive(&mut self, packet: &[u8], now: u64) -> Result<Option<Vec<u8>>> {
        let id = *packet.get(1).ok_or_else(|| anyhow!("missing sender"))?;
        let contact = self
            .owners
            .get(&id)
            .or_else(|| self.users.get(&id))
            .ok_or_else(|| anyhow!("unknown sender"))?;
        let (h, body) = contact.verify(packet, now)?;
        ensure!(
            h.to == CURATOR && self.last_request.get(&id).is_none_or(|last| h.request > *last),
            "wrong recipient or replay"
        );
        let response = match h.kind {
            REGISTER => {
                ensure!(
                    self.owners.contains_key(&id) && !self.identifiers.contains_key(&id),
                    "invalid registration"
                );
                ensure!(
                    (SEALED_OVERHEAD + 1..=SEALED_OVERHEAD + 256).contains(&body.len()),
                    "invalid sealed identifier length"
                );
                let private = self.party.open(h, body)?;
                ensure!(!self.identifiers.values().any(|v| *v == private), "duplicate identifier");
                let reply = self.party.sign(h.response(PARAMETERS), &self.public.to_bytes())?;
                self.identifiers.insert(id, private);
                Some(reply)
            }
            REQUEST_KEY => {
                let (owner, value) = selector(body)?;
                ensure!(
                    self.permissions.contains(&(id, owner, value)) && self.quota.get(&id).copied().unwrap_or(0) > 0,
                    "key request denied"
                );
                let private = self
                    .identifiers
                    .get(&owner)
                    .ok_or_else(|| anyhow!("owner has not registered"))?;
                let key = match self.issued.get(&(owner, value)) {
                    Some(key) => key.clone(),
                    None => self.master.derive_key(private, value, &mut rand::rng()).to_bytes(),
                };
                let response = h.response(ISSUE);
                let sealed = contact.seal(response, &key)?;
                let pk = self.public.to_bytes();
                let mut payload = (pk.len() as u32).to_be_bytes().to_vec();
                payload.extend(pk);
                payload.extend(sealed);
                let reply = self.party.sign(response, &payload)?;
                self.issued.entry((owner, value)).or_insert(key);
                *self.quota.get_mut(&id).unwrap() -= 1;
                Some(reply)
            }
            UPLOAD => {
                ensure!(self.identifiers.contains_key(&id) && body.len() >= 8, "invalid upload");
                let record = u64::from_be_bytes(body[..8].try_into()?);
                ensure!(!self.records.contains_key(&(id, record)), "record already exists");
                self.public.read_ciphertext(&body[8..]).map_err(anyhow::Error::msg)?;
                self.records.insert((id, record), body[8..].to_vec());
                None
            }
            ACCESS => {
                let (owner, record) = selector(body)?;
                ensure!(self.record_access.contains(&(id, owner, record)), "record access denied");
                let data = self.records.get(&(owner, record)).ok_or_else(|| anyhow!("unknown record"))?;
                Some(self.party.sign(h.response(RECORD), data)?)
            }
            _ => bail!("unexpected message type"),
        };
        self.last_request.insert(id, h.request);
        if let Some(emit) = self.observe {
            emit(Trace::Wire(h.kind, packet));
            if let Some(reply) = &response {
                emit(Trace::Wire(reply[0], reply));
            }
        }
        Ok(response)
    }
}
fn selector(body: &[u8]) -> Result<(u8, u64)> {
    ensure!(body.len() == 9, "invalid owner/value or owner/record selector");
    Ok((body[0], u64::from_be_bytes(body[1..].try_into()?)))
}
pub fn select(owner: u8, value: u64) -> Vec<u8> {
    let mut out = vec![owner];
    out.extend_from_slice(&value.to_be_bytes());
    out
}

pub fn issued_key(
    user: &Party,
    curator: &Contact,
    request: Header,
    reply: &[u8],
    now: u64,
) -> Result<(Public, poulpy_aosh::QueryKey)> {
    let response = request.response(ISSUE);
    let payload = curator.response(reply, response, now)?;
    ensure!(payload.len() >= 4, "truncated key response");
    let len = u32::from_be_bytes(payload[..4].try_into()?) as usize;
    let (params, sealed) = payload[4..]
        .split_at_checked(len)
        .ok_or_else(|| anyhow!("invalid public key length"))?;
    let public = Public::from_bytes(params).map_err(anyhow::Error::msg)?;
    let key = public
        .read_query_key(&user.open(response, sealed)?)
        .map_err(anyhow::Error::msg)?;
    Ok((public, key))
}

impl Party {
    pub fn request(&self, kind: u8, seq: u64, time: u64) -> Header {
        Header {
            kind,
            from: self.id,
            to: CURATOR,
            request: seq,
            time,
        }
    }
    pub fn register(&self, curator: &mut Curator, private: &[u8], seq: u64, now: u64) -> Result<Public> {
        let h = self.request(REGISTER, seq, now);
        let packet = self.sign(h, &curator.contact().seal(h, private)?)?;
        let reply = curator.receive(&packet, now)?.ok_or_else(|| anyhow!("missing parameters"))?;
        Public::from_bytes(curator.contact().response(&reply, h.response(PARAMETERS), now)?).map_err(anyhow::Error::msg)
    }
    pub fn obtain_key(
        &self,
        curator: &mut Curator,
        owner: u8,
        value: u64,
        seq: u64,
        now: u64,
    ) -> Result<(Public, poulpy_aosh::QueryKey)> {
        let h = self.request(REQUEST_KEY, seq, now);
        let packet = self.sign(h, &select(owner, value))?;
        let reply = curator
            .receive(&packet, now)?
            .ok_or_else(|| anyhow!("missing key response"))?;
        issued_key(self, curator.contact(), h, &reply, now)
    }
    pub fn upload(&self, curator: &mut Curator, record: u64, ct: &poulpy_aosh::Ciphertext, seq: u64, now: u64) -> Result<()> {
        let mut body = record.to_be_bytes().to_vec();
        body.extend(ct.to_bytes());
        let packet = self.sign(self.request(UPLOAD, seq, now), &body)?;
        curator.receive(&packet, now)?;
        Ok(())
    }
    pub fn retrieve(
        &self,
        curator: &mut Curator,
        public: &Public,
        owner: u8,
        record: u64,
        seq: u64,
        now: u64,
    ) -> Result<poulpy_aosh::Ciphertext> {
        let h = self.request(ACCESS, seq, now);
        let packet = self.sign(h, &select(owner, record))?;
        let reply = curator
            .receive(&packet, now)?
            .ok_or_else(|| anyhow!("missing record response"))?;
        public
            .read_ciphertext(curator.contact().response(&reply, h.response(RECORD), now)?)
            .map_err(anyhow::Error::msg)
    }
}

/// Runs Figure 1 including key provisioning, all seven signed messages, and local equality decoding.
pub fn run(preset: Preset, values: &[u64], value: u64, now: u64) -> Result<Vec<bool>> {
    run_observed(preset, values, value, now, None)
}

pub fn run_observed(preset: Preset, values: &[u64], value: u64, now: u64, observe: Option<fn(Trace<'_>)>) -> Result<Vec<bool>> {
    let owner = Party::new(1)?;
    let user = Party::new(2)?;
    let mut curator = Curator::new(preset)?;
    curator.observe = observe;
    curator.enroll(owner.id, &owner.contact, None)?;
    curator.enroll(user.id, &user.contact, Some(1))?;
    curator.grant(user.id, owner.id, value)?;
    curator.grant_record(user.id, owner.id, 1)?;
    let private = rand::random::<[u8; 32]>();
    let public = owner.register(&mut curator, &private, 1, now)?;
    let (params, key) = user.obtain_key(&mut curator, owner.id, value, 1, now)?;
    let ct = public.encrypt(&private, values, &mut rand::rng());
    if let Some(emit) = observe {
        emit(Trace::Encrypted(ct.to_bytes().len()));
    }
    owner.upload(&mut curator, 1, &ct, 2, now)?;
    let ct = user.retrieve(&mut curator, &params, owner.id, 1, 2, now)?;
    params
        .decrypt_observed(&key, &ct, |position, check, scalar, residual, public, decoded| {
            if let Some(emit) = observe {
                emit(Trace::Check {
                    position,
                    check,
                    scalar,
                    residual,
                    public,
                    decoded,
                });
            }
        })
        .map_err(anyhow::Error::msg)
}
