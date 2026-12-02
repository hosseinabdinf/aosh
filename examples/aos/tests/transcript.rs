use anyhow::Result;
use poulpy_aos_protocol::{transport::Party, *};
use poulpy_aosh::Preset;

#[test]
fn authorized_masks_and_rejected_messages() -> Result<()> {
    let mut kc = Curator::new(Preset::Small)?;
    let owner = Party::new(1)?;
    let other = Party::new(2)?;
    let user = Party::new(3)?;
    let peer = Party::new(4)?;
    for o in [&owner, &other] {
        kc.enroll(o.id, &o.contact, None)?;
    }
    for u in [&user, &peer] {
        kc.enroll(u.id, &u.contact, Some(1))?;
        kc.grant(u.id, 1, 7)?;
        kc.grant_record(u.id, 1, 11)?;
    }
    let pk = owner.register(&mut kc, b"owner", 1, 100)?;
    assert!(other.register(&mut kc, b"owner", 1, 100).is_err());
    let register = other.request(REGISTER, 1, 100);
    for bad_identifier in [&[][..], &[b'x'; 257][..]] {
        let sealed = kc.contact().seal(register, bad_identifier)?;
        let packet = other.sign(register, &sealed)?;
        assert_eq!(
            kc.receive(&packet, 100).unwrap_err().to_string(),
            "invalid sealed identifier length"
        );
    }
    let pk_other = other.register(&mut kc, b"second", 1, 100)?;
    let ct = pk.encrypt(b"owner", &[7, 1, 7], &mut rand::rng());
    let mut invalid_upload = 11u64.to_be_bytes().to_vec();
    invalid_upload.extend_from_slice(&ct.to_bytes());
    invalid_upload.pop();
    assert!(
        kc.receive(&owner.sign(owner.request(UPLOAD, 2, 100), &invalid_upload)?, 100)
            .is_err()
    );
    assert!(
        kc.receive(&user.sign(user.request(UPLOAD, 1, 100), &invalid_upload)?, 100)
            .is_err()
    );
    owner.upload(&mut kc, 11, &ct, 2, 100)?;
    let replacement = pk.encrypt(b"owner", &[0], &mut rand::rng());
    assert!(owner.upload(&mut kc, 11, &replacement, 3, 100).is_err());
    let other_ct = pk_other.encrypt(b"second", &[7], &mut rand::rng());
    other.upload(&mut kc, 11, &other_ct, 2, 100)?;
    let h = user.request(REQUEST_KEY, 1, 100);
    assert!(kc.receive(&user.sign(h, &[1, 7])?, 100).is_err());
    assert!(
        kc.receive(
            &user.sign(poulpy_aos_protocol::transport::Header { to: 2, ..h }, &select(1, 7))?,
            100
        )
        .is_err()
    );
    assert!(kc.receive(&user.sign(h, &select(2, 7))?, 100).is_err());
    let packet = user.sign(h, &select(1, 7))?;
    let mut tampered = packet.clone();
    tampered[20] ^= 1;
    assert!(kc.receive(&tampered, 100).is_err());
    assert!(kc.receive(&packet, 200).is_err());
    let reply = kc.receive(&packet, 100)?.unwrap();
    assert!(kc.receive(&packet, 100).is_err());
    assert!(user.obtain_key(&mut kc, 1, 7, 2, 100).is_err());
    assert!(issued_key(&peer, kc.contact(), h, &reply, 100).is_err());
    assert!(issued_key(&user, kc.contact(), user.request(REQUEST_KEY, 99, 100), &reply, 100).is_err());
    let (params, key) = issued_key(&user, kc.contact(), h, &reply, 100)?;
    let (_, peer_key) = peer.obtain_key(&mut kc, 1, 7, 1, 100)?;
    assert_eq!(key.to_bytes(), peer_key.to_bytes());
    assert!(user.retrieve(&mut kc, &params, 2, 11, 2, 100).is_err());
    assert!(user.retrieve(&mut kc, &params, 1, 12, 2, 100).is_err());
    let ct = user.retrieve(&mut kc, &params, 1, 11, 2, 100)?;
    assert_eq!(params.decrypt_matches(&key, &ct).unwrap(), [true, false, true]);
    Ok(())
}
