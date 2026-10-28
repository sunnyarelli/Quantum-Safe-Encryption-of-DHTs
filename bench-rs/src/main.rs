//! Native timings of the core operations of group-epoch sealing, re-implemented in Rust on
//! aws-lc-rs: hybrid X25519 + ML-KEM-768 wraps, Ed25519 + ML-DSA-65 signatures, SHA3-256,
//! HKDF-SHA256 and ChaCha20-Poly1305. Same record shapes as the Python prototype (`acdht`), but
//! not byte-compatible with it: the purpose is timing, not interoperability.
//!
//!     cargo run --release            (prints a Markdown table, median of repeated runs)
use std::time::Instant;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey as AgreePub, X25519};
use aws_lc_rs::digest::{digest, SHA3_256};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};

const LABEL: &[u8] = b"ACDHT-hybrid-kem-v1";

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
        buf.extend_from_slice(p);
    }
    let d = digest(&SHA3_256, &buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hkdf(key: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &[0u8; 32]), key);
    let mut m = info.to_vec();
    m.push(1);
    let okm = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, prk.as_ref()), &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm.as_ref()[..32]);
    out
}

fn seal(key: &[u8; 32], ad: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).unwrap());
    let mut buf = msg.to_vec();
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key([0u8; 12]), Aad::from(ad), &mut buf).unwrap();
    buf
}

fn open(key: &[u8; 32], ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key)?);
    let mut buf = ct.to_vec();
    let n = k.open_in_place(Nonce::assume_unique_for_key([0u8; 12]), Aad::from(ad), &mut buf)?.len();
    buf.truncate(n);
    Ok(buf)
}

struct Member {
    id: [u8; 32],
    x: PrivateKey,
    x_pk: Vec<u8>,
    m: DecapsulationKey<aws_lc_rs::kem::AlgorithmId>,
    m_pk: Vec<u8>,
}

impl Member {
    fn new(rng: &SystemRandom) -> Self {
        let x = PrivateKey::generate(&X25519).unwrap();
        let x_pk = x.compute_public_key().unwrap().as_ref().to_vec();
        let m = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let m_pk = m.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec();
        let mut id = [0u8; 32];
        rng.fill(&mut id).unwrap();
        Member { id, x, x_pk, m, m_pk }
    }
}

fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut b = LABEL.to_vec();
    b.push(2);
    for p in [ss_m, ss_x, ct_x, pk_x] {
        b.extend_from_slice(p);
    }
    let d = digest(&SHA3_256, &b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn encap(m_pk: &[u8], x_pk: &[u8]) -> ([u8; 32], Vec<u8>) {
    let ek = EncapsulationKey::new(&ML_KEM_768, m_pk).unwrap();
    let (ct_m, ss_m) = ek.encapsulate().unwrap();
    let e = PrivateKey::generate(&X25519).unwrap();
    let ct_x = e.compute_public_key().unwrap().as_ref().to_vec();
    let ss_x = agreement::agree(&e, &AgreePub::new(&X25519, x_pk), Unspecified, |k| Ok(k.to_vec())).unwrap();
    let ss = combine(ss_m.as_ref(), &ss_x, &ct_x, x_pk);
    let mut ct = ct_m.as_ref().to_vec();
    ct.extend_from_slice(&ct_x);
    (ss, ct)
}

fn decap(me: &Member, ct: &[u8]) -> [u8; 32] {
    let (ct_m, ct_x) = ct.split_at(1088);
    let ss_m = me.m.decapsulate(Ciphertext::from(ct_m)).unwrap();
    let ss_x = agreement::agree(&me.x, &AgreePub::new(&X25519, ct_x), Unspecified, |k| Ok(k.to_vec())).unwrap();
    combine(ss_m.as_ref(), &ss_x, ct_x, &me.x_pk)
}

struct Admin {
    ed: Ed25519KeyPair,
    dsa: PqdsaKeyPair,
}

struct Epoch {
    header: Vec<u8>,
    entries: Vec<([u8; 32], Vec<u8>, Vec<u8>)>, // member id, KEM ciphertext, wrapped key
    sig_ed: Vec<u8>,
    sig_dsa: Vec<u8>,
}

fn entries_hash(e: &[([u8; 32], Vec<u8>, Vec<u8>)]) -> [u8; 32] {
    let mut b = Vec::with_capacity(e.len() * 1200);
    for (id, ct, w) in e {
        b.extend_from_slice(id);
        b.extend_from_slice(ct);
        b.extend_from_slice(w);
    }
    sha3(&[&b])
}

fn create_epoch(admin: &Admin, group: &[u8; 16], epoch: u32, members: &[Member]) -> Epoch {
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key).unwrap();
    let commit = sha3(&[b"epoch-commit", group, &epoch.to_be_bytes(), &key]);
    let mut header = b"ACE2".to_vec();
    header.extend_from_slice(group);
    header.extend_from_slice(&epoch.to_be_bytes());
    header.extend_from_slice(&[2, 2]);
    header.extend_from_slice(&[0u8; 64]); // policy hash + prev (fixed for timing)
    header.extend_from_slice(&commit);
    let entries = members
        .iter()
        .map(|m| {
            let (ss, ct) = encap(&m.m_pk, &m.x_pk);
            let mut ad = header.clone();
            ad.extend_from_slice(&m.id);
            let mut info = b"wrap".to_vec();
            info.extend_from_slice(&sha3(&[&ad]));
            let w = seal(&hkdf(&ss, &info), &ad, &key);
            (m.id, ct, w)
        })
        .collect::<Vec<_>>();
    let mut digest_in = header.clone();
    digest_in.extend_from_slice(&entries_hash(&entries));
    let sig_ed = admin.ed.sign(&digest_in).as_ref().to_vec();
    let mut sig_dsa = vec![0u8; 3309];
    let n = admin.dsa.sign(&digest_in, &mut sig_dsa).unwrap();
    sig_dsa.truncate(n);
    Epoch { header, entries, sig_ed, sig_dsa }
}

fn verify(admin_ed: &[u8], admin_dsa: &[u8], ep: &Epoch) -> bool {
    let mut digest_in = ep.header.clone();
    digest_in.extend_from_slice(&entries_hash(&ep.entries));
    UnparsedPublicKey::new(&ED25519, admin_ed).verify(&digest_in, &ep.sig_ed).is_ok()
        && UnparsedPublicKey::new(&ML_DSA_65, admin_dsa).verify(&digest_in, &ep.sig_dsa).is_ok()
}

fn member_unwrap(me: &Member, admin_ed: &[u8], admin_dsa: &[u8], ep: &Epoch, group: &[u8; 16]) -> [u8; 32] {
    assert!(verify(admin_ed, admin_dsa, ep));
    let (_, ct, w) = ep.entries.iter().find(|(id, _, _)| *id == me.id).unwrap();
    let ss = decap(me, ct);
    let mut ad = ep.header.clone();
    ad.extend_from_slice(&me.id);
    let mut info = b"wrap".to_vec();
    info.extend_from_slice(&sha3(&[&ad]));
    let k = open(&hkdf(&ss, &info), &ad, w).unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(&k);
    let epoch = u32::from_be_bytes(ep.header[20..24].try_into().unwrap());
    assert_eq!(sha3(&[b"epoch-commit", group, &epoch.to_be_bytes(), &key])[..], ep.header[90..122]);
    key
}

fn median_ms<F: FnMut()>(reps: usize, mut f: F) -> f64 {
    f(); // warm-up
    let mut ts: Vec<f64> = (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    ts[ts.len() / 2]
}

fn main() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let admin = Admin {
        ed: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
        dsa: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
    };
    let admin_ed = admin.ed.public_key().as_ref().to_vec();
    let admin_dsa = admin.dsa.public_key().as_ref().to_vec();
    let group = [7u8; 16];

    println!("<!-- aws-lc-rs 1.18.2, release build, one core; median of repeated runs after warm-up -->");
    println!("| operation | members | time (ms) | record bytes |");
    println!("|---|---|---|---|");
    for n in [10usize, 100, 1000] {
        let members: Vec<Member> = (0..n).map(|_| Member::new(&rng)).collect();
        let reps = if n == 1000 { 7 } else { 21 };
        let mut ep = create_epoch(&admin, &group, 1, &members);
        let bytes = ep.header.len()
            + ep.entries.iter().map(|(i, c, w)| i.len() + c.len() + w.len()).sum::<usize>()
            + 1 + 1 + ep.sig_ed.len() + ep.sig_dsa.len();
        let t_create = median_ms(reps, || ep = create_epoch(&admin, &group, 1, &members));
        let t_member = median_ms(reps, || {
            member_unwrap(&members[n / 2], &admin_ed, &admin_dsa, &ep, &group);
        });
        let t_node = median_ms(reps, || assert!(verify(&admin_ed, &admin_dsa, &ep)));
        let key = member_unwrap(&members[0], &admin_ed, &admin_dsa, &ep, &group);
        let payload = vec![0u8; 1024];
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce).unwrap();
        // record key derivation is part of every seal and open, as in the prototype
        let rk = |nonce: &[u8; 16]| hkdf(&key, &[b"record".as_ref(), &group, &1u32.to_be_bytes(), nonce].concat());
        // associated data is the record header, as in the prototype: "ACD1" || G || e || nonce
        let hdr = |nonce: &[u8; 16]| [b"ACD1".as_ref(), &group, &1u32.to_be_bytes(), nonce].concat();
        let mut rec = Vec::new();
        let t_seal = median_ms(1001, || {
            rng.fill(&mut nonce).unwrap();
            rec = seal(&rk(&nonce), &hdr(&nonce), &payload)
        }) * 1e3;
        let t_open = median_ms(1001, || {
            open(&rk(&nonce), &hdr(&nonce), &rec).unwrap();
        }) * 1e3;
        println!("| create epoch | {n} | {t_create:.2} | {bytes} |");
        println!("| member verify + unwrap | {n} | {t_member:.3} | — |");
        println!("| storage-node validate | {n} | {t_node:.3} | — |");
        println!("| seal 1 KiB record | {n} | {t_seal:.1} µs | {} |", 56 + payload.len());
        println!("| open 1 KiB record | {n} | {t_open:.1} µs | — |");
    }
}
