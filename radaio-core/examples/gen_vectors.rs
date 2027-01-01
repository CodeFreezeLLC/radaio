#![allow(clippy::many_single_char_names)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a development tool: it may stop on the first problem and print what it makes"
)]
//! Generates the cross-language vector suite in `vectors/v1/` (consumed by this crate's `tests/vectors.rs` and by the
//! service's `ExUnit` suite). Deterministic: fixed seeds, fixed times, Ed25519 is deterministic.
//!
//! Run: `cargo run -p radaio-core --example gen_vectors`
//!
//! Every reject case carries exactly ONE fault so that both verifiers must report the same category.

use radaio_core::auth::sign_auth;
use radaio_core::encoding::{b64_decode, b64_encode, Bytes};
use radaio_core::fp::Fingerprint;
use radaio_core::identity::IdentityKey;
use radaio_core::request::{self, SignedRequest};
use radaio_core::token::{
    ek_binding, issue, lifetime, AgentStatus, Cap, CertClaims, ContactClaims, InviteClaims,
    OpProofClaims, Scope, TokenType, MAX_TOKEN_LEN,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000; // 2027-01-15, fixed "now" for every case

fn key(n: u8) -> IdentityKey {
    IdentityKey::from_seed([n; 32])
}

const NAMES: &[(&str, u8)] = &[
    ("alice", 1),
    ("bob", 2),
    ("carol", 3),
    ("ca", 10),
    ("ctl", 20),
    ("daemon", 21),
];

fn named(name: &str) -> IdentityKey {
    key(NAMES.iter().find(|(n, _)| *n == name).unwrap().1)
}

fn encode(payload: &[u8], sig: &[u8; 64]) -> String {
    format!("{}.{}", b64_encode(payload), b64_encode(sig))
}

/// Sign arbitrary payload bytes under a type's domain (for hand-built malformed payloads).
fn sign_raw(k: &IdentityKey, t: TokenType, payload: &[u8]) -> String {
    encode(payload, &k.sign(&t.domain(), payload))
}

fn contact(iss: &IdentityKey, sub: &IdentityKey) -> ContactClaims {
    ContactClaims {
        t: "contact".into(),
        v: 1,
        iss: iss.fingerprint(),
        iss_key: iss.public().to_wire(),
        sub: sub.fingerprint(),
        scope: Scope::Send,
        caps: vec![Cap::Chat],
        iat: NOW - 3600,
        exp: NOW + 7 * 24 * 3600,
        jti: Bytes([0x11; 16]),
    }
}

fn cert(ca: &IdentityKey, agent: &IdentityKey) -> CertClaims {
    let ek = [0x42u8; radaio_core::kem::EK_LEN];
    let jti = [0x22u8; 16];
    let exp = NOW + 20 * 3600;
    CertClaims {
        t: "cert".into(),
        v: 1,
        sub: agent.fingerprint(),
        sub_key: agent.public().to_wire(),
        ek: Bytes(ek),
        ekb: Bytes(ek_binding(agent, &ek, &jti, exp)),
        handle: "alice".into(),
        name: "alice".into(),
        acct_tag: "tag_01HZX".into(),
        st: AgentStatus::Claimed,
        iat: NOW - 4 * 3600,
        exp,
        jti: Bytes(jti),
        okey: None,
        apol: None,
    }
    .tap_ca(ca)
}

trait TapCa {
    fn tap_ca(self, _ca: &IdentityKey) -> Self;
}
impl TapCa for CertClaims {
    fn tap_ca(self, _ca: &IdentityKey) -> Self {
        self
    }
}

fn invite(iss: &IdentityKey) -> InviteClaims {
    InviteClaims {
        t: "invite".into(),
        v: 1,
        iss: iss.fingerprint(),
        iss_key: iss.public().to_wire(),
        sub: "*".into(),
        scope: "invite".into(),
        iat: NOW - 60,
        exp: NOW + 3600,
        jti: Bytes([0x33; 16]),
    }
}

fn opproof(daemon: &IdentityKey, contact_fp: Option<Fingerprint>) -> OpProofClaims {
    OpProofClaims {
        t: "opproof".into(),
        v: 1,
        aud: daemon.fingerprint(),
        action: "approve_pair".into(),
        contact_fp,
        generation: 3,
        args_sha256: Bytes([0x44; 32]),
        iat: NOW - 10,
        exp: NOW + 300,
        nonce: Bytes([0x55; 16]),
        kid: "k1".into(),
    }
}

struct Case {
    name: &'static str,
    t: TokenType,
    token: String,
    expect: Result<Value, &'static str>,
    extra: Value,
}

fn accept(name: &'static str, t: TokenType, token: String, claims: Value, extra: Value) -> Case {
    Case {
        name,
        t,
        token,
        expect: Ok(claims),
        extra,
    }
}

fn reject(
    name: &'static str,
    t: TokenType,
    token: String,
    reason: &'static str,
    extra: Value,
) -> Case {
    Case {
        name,
        t,
        token,
        expect: Err(reason),
        extra,
    }
}

fn json_of<T: Serialize>(c: &T) -> String {
    serde_json::to_string(c).unwrap()
}

fn find_invalid_point() -> [u8; 32] {
    for i in 0u8..=255 {
        let b = [i; 32];
        if radaio_core::identity::IdentityPublic::from_bytes(&b).is_none() {
            return b;
        }
    }
    panic!("no invalid point found");
}

/// `envelope.json`: header byte layout cases and sealed envelopes that must open (or fail with a
/// named reason) given the recipient's X-Wing seed and the sender's identity. X-Wing encapsulation is randomized, so
/// (CI note) this file differs on every run and is excluded from CI's "vectors are current" diff; the vectors test
/// is what verifies the committed copy still opens. The other files are deterministic and are diffed.
/// the sealed frames are fixed artefacts to be *opened*, not regenerated byte for byte.
fn envelope_vectors(out: &std::path::Path) {
    use radaio_core::envelope::{open, seal, Envelope, Header, OpenError, HEADER_LEN};
    use radaio_core::kem::EncSecret;
    let alice = named("alice");
    let bob = named("bob");
    let carol = named("carol");
    let bob_enc = EncSecret::from_seed([0xB0; 32]);
    let other_enc = EncSecret::from_seed([0xB1; 32]);
    let bob_ek = bob_enc.public_bytes();
    let grant = issue(&bob, TokenType::Contact, &contact(&bob, &alice)); // bob → alice: alice may send to bob
    let id = [0x11u8; 16];
    let ts = 1_800_000_000u64;

    // header cases: field values → exact bytes
    let h = Header {
        from: alice.fingerprint(),
        to: bob.fingerprint(),
        id,
        ekid: radaio_core::kem::ekid(&bob_ek),
        ts,
        ttl_s: 120,
        token_sha256: sha2::Sha256::digest(grant.as_bytes()).into(),
    };
    let hb = h.to_bytes();
    assert_eq!(hb.len(), HEADER_LEN);
    let headers = json!([{
        "name": "header_basic",
        "from": alice.fingerprint().to_string(), "to": bob.fingerprint().to_string(),
        "id": b64_encode(&id), "ekid": b64_encode(&h.ekid), "ts": ts, "ttl_s": 120,
        "token_sha256": hex::encode(h.token_sha256),
        "bytes_hex": hex::encode(hb),
    }]);

    let body = br#"{"type":"text","text":"hello bob"}"#;
    let env = seal(
        &alice,
        &bob.fingerprint(),
        &bob_ek,
        &grant,
        body,
        id,
        ts,
        120,
    )
    .unwrap();
    let frame = |e: &Envelope| serde_json::to_value(e).unwrap();
    let mut sealed: Vec<Value> = Vec::new();
    let mut case = |name: &str,
                    e: &Envelope,
                    keys: &[&EncSecret],
                    sender: &IdentityKey,
                    now: u64,
                    expect: Result<&[u8], OpenError>| {
        let got = open(&bob.fingerprint(), keys, &sender.public(), e, now);
        match (&got, &expect) {
            (Ok(b), Ok(x)) => assert_eq!(b.as_slice(), *x, "{name}"),
            (Err(g), Err(x)) => assert_eq!(g, x, "{name}"),
            _ => panic!("{name}: got {got:?}, expected {expect:?}"),
        }
        sealed.push(json!({
            "name": name, "frame": frame(e), "me": bob.fingerprint().to_string(), "sender": sender.fingerprint().to_string(), "now": now,
            "recipient_enc_seeds_hex": keys.iter().map(|k| hex::encode(k.seed())).collect::<Vec<_>>(),
            "expect": match expect { Ok(b) => json!({"ok": true, "body": String::from_utf8_lossy(b)}), Err(e) => json!({"ok": false, "reason": format!("{e:?}")}) },
        }));
    };
    case("open_ok", &env, &[&bob_enc], &alice, ts + 5, Ok(body));
    case(
        "open_ok_with_previous_key_first",
        &env,
        &[&other_enc, &bob_enc],
        &alice,
        ts + 5,
        Ok(body),
    );
    case(
        "unknown_ekid",
        &env,
        &[&other_enc],
        &alice,
        ts + 5,
        Err(OpenError::UnknownEkid),
    );
    case(
        "stale_past",
        &env,
        &[&bob_enc],
        &alice,
        ts + 120 + 121,
        Err(OpenError::Stale),
    );
    case(
        "stale_future",
        &env,
        &[&bob_enc],
        &alice,
        ts - 121,
        Err(OpenError::Stale),
    );
    case(
        "wrong_sender_identity",
        &env,
        &[&bob_enc],
        &carol,
        ts + 5,
        Err(OpenError::Signature),
    );
    let mut t = env.clone();
    t.token = issue(&bob, TokenType::Contact, &contact(&bob, &carol)); // swap the token: header hash changes → AEAD fails
    case(
        "token_swapped",
        &t,
        &[&bob_enc],
        &alice,
        ts + 5,
        Err(OpenError::Ciphertext),
    );
    let mut c = env.clone();
    let mut ct = b64_decode(&c.ct).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 1;
    c.ct = b64_encode(&ct);
    case(
        "ciphertext_bit_flipped",
        &c,
        &[&bob_enc],
        &alice,
        ts + 5,
        Err(OpenError::Ciphertext),
    );
    let mut r = env.clone();
    r.ttl_s = 0;
    case(
        "ttl_zero",
        &r,
        &[&bob_enc],
        &alice,
        ts + 5,
        Err(OpenError::Shape),
    );
    let mut n = env.clone();
    n.to = carol.fingerprint();
    case(
        "not_for_me",
        &n,
        &[&bob_enc],
        &alice,
        ts + 5,
        Err(OpenError::NotForMe),
    );

    // The sealed frames differ on every run (X-Wing encapsulation is randomized). A file already here whose headers
    // are today's and whose every frame still opens to what it says is kept, so the published copy does not change on
    // each release; otherwise the new one is written.
    let path = out.join("envelope.json");
    if let Some(kept) = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        let names = [&alice, &bob, &carol];
        if kept["headers"] == headers && still_opens(&kept["sealed"], &sealed, &names) {
            println!("envelope.json kept: its frames still open as they say");
            return;
        }
    }
    fs::write(
        &path,
        serde_json::to_string_pretty(&json!({"headers": headers, "sealed": sealed})).unwrap(),
    )
    .unwrap();
}

/// Does every case of a kept `sealed` list still open (or fail) exactly as it says, with the same case names in the
/// same order as today's?
fn still_opens(kept: &Value, today: &[Value], names: &[&IdentityKey]) -> bool {
    use radaio_core::envelope::{open, Envelope};
    use radaio_core::kem::EncSecret;
    let Some(cases) = kept.as_array() else {
        return false;
    };
    if cases.len() != today.len() || cases.iter().zip(today).any(|(k, t)| k["name"] != t["name"]) {
        return false;
    }
    cases.iter().all(|c| {
        let Ok(env) = serde_json::from_value::<Envelope>(c["frame"].clone()) else {
            return false;
        };
        let keys: Vec<EncSecret> = c["recipient_enc_seeds_hex"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| hex::decode(h.as_str()?).ok())
            .filter_map(|b| <[u8; 32]>::try_from(b).ok())
            .map(EncSecret::from_seed)
            .collect();
        let key_refs: Vec<&EncSecret> = keys.iter().collect();
        let (Some(me), Some(sender)) = (
            c["me"].as_str().and_then(Fingerprint::parse),
            names
                .iter()
                .find(|k| Some(k.fingerprint().to_string().as_str()) == c["sender"].as_str()),
        ) else {
            return false;
        };
        let got = open(
            &me,
            &key_refs,
            &sender.public(),
            &env,
            c["now"].as_u64().unwrap_or(0),
        );
        match (got, c["expect"]["ok"].as_bool()) {
            (Ok(body), Some(true)) => {
                c["expect"]["body"].as_str() == Some(&*String::from_utf8_lossy(&body))
            }
            (Err(e), Some(false)) => c["expect"]["reason"].as_str() == Some(&format!("{e:?}")),
            _ => false,
        }
    })
}

fn main() {
    let out = {
        let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        loop {
            if dir.join("vectors").is_dir()
                || dir.join("Cargo.toml").is_file() && dir.join("LICENSE").is_file()
            {
                break dir.join("vectors/v1");
            }
            assert!(dir.pop(), "no vectors directory above the crate");
        }
    };
    fs::create_dir_all(&out).unwrap();
    envelope_vectors(&out);

    // ---- keys.json
    let keys: Vec<Value> = NAMES
        .iter()
        .map(|(n, s)| {
            let k = key(*s);
            json!({
                "name": n,
                "seed_hex": hex::encode([*s; 32]),
                "ed_pub": b64_encode(k.public().as_bytes()),
                "fp": k.fingerprint().to_string(),
                "safety_number": k.fingerprint().safety_number(),
            })
        })
        .collect();
    fs::write(
        out.join("keys.json"),
        serde_json::to_string_pretty(&keys).unwrap(),
    )
    .unwrap();

    let alice = named("alice");
    let bob = named("bob");
    let carol = named("carol");
    let ca = named("ca");
    let ctl = named("ctl");
    let daemon = named("daemon");
    let afp = alice.fingerprint().to_string();
    let bfp = bob.fingerprint().to_string();
    let cfp = carol.fingerprint().to_string();
    let dfp = daemon.fingerprint().to_string();
    let ctl_keys = json!([{"kid": "k1", "key": "ctl"}]);

    let mut cases: Vec<Case> = Vec::new();

    // ---- contact: accept
    let c = contact(&alice, &bob);
    let tok = issue(&alice, TokenType::Contact, &c);
    cases.push(accept(
        "contact_send_ok",
        TokenType::Contact,
        tok.clone(),
        json!({"iss": afp, "sub": bfp, "scope": "send", "caps": ["chat"]}),
        json!({"expect_iss": afp, "expect_sub": bfp}),
    ));
    cases.push(accept(
        "contact_no_expectations",
        TokenType::Contact,
        tok.clone(),
        json!({"iss": afp}),
        json!({}),
    ));
    let mut c2 = contact(&alice, &bob);
    c2.scope = Scope::Ctl;
    c2.caps = vec![Cap::Chat];
    cases.push(accept(
        "contact_ctl_ok",
        TokenType::Contact,
        issue(&alice, TokenType::Contact, &c2),
        json!({"scope": "ctl"}),
        json!({}),
    ));
    let mut c3 = contact(&alice, &bob);
    c3.caps = vec![Cap::Chat, Cap::Attach];
    cases.push(accept(
        "contact_two_caps_ok",
        TokenType::Contact,
        issue(&alice, TokenType::Contact, &c3),
        json!({"caps": ["chat", "attach"]}),
        json!({}),
    ));
    let mut c4 = contact(&alice, &bob);
    c4.iat = NOW + 120;
    c4.exp = NOW + 120 + 3600;
    cases.push(accept(
        "contact_iat_at_skew_edge",
        TokenType::Contact,
        issue(&alice, TokenType::Contact, &c4),
        json!({}),
        json!({}),
    ));
    let mut c5 = contact(&alice, &bob);
    c5.iat = NOW - lifetime::CONTACT_S + 1;
    c5.exp = NOW + 1;
    cases.push(accept(
        "contact_max_lifetime_ok",
        TokenType::Contact,
        issue(&alice, TokenType::Contact, &c5),
        json!({}),
        json!({}),
    ));
    let mut c6 = contact(&alice, &bob);
    c6.caps = vec![];
    cases.push(accept(
        "contact_empty_caps_ok",
        TokenType::Contact,
        issue(&alice, TokenType::Contact, &c6),
        json!({"caps": []}),
        json!({}),
    ));

    // ---- contact: reject (one fault each)
    cases.push(reject(
        "too_long",
        TokenType::Contact,
        "A".repeat(MAX_TOKEN_LEN + 1),
        "TooLong",
        json!({}),
    ));
    cases.push(reject(
        "shape_no_dot",
        TokenType::Contact,
        tok.replace('.', ""),
        "Shape",
        json!({}),
    ));
    cases.push(reject(
        "shape_two_dots",
        TokenType::Contact,
        format!("{tok}.AA"),
        "Shape",
        json!({}),
    ));
    cases.push(reject(
        "shape_empty_sig",
        TokenType::Contact,
        format!("{}.", tok.split('.').next().unwrap()),
        "Shape",
        json!({}),
    ));
    cases.push(reject(
        "shape_empty_payload",
        TokenType::Contact,
        format!(".{}", tok.split('.').nth(1).unwrap()),
        "Shape",
        json!({}),
    ));
    {
        let (p, _) = tok.split_once('.').unwrap();
        cases.push(reject(
            "shape_sig_63_bytes",
            TokenType::Contact,
            format!("{p}.{}", b64_encode(&[0u8; 63])),
            "Shape",
            json!({}),
        ));
        cases.push(reject(
            "encoding_padding",
            TokenType::Contact,
            format!("{tok}="),
            "Encoding",
            json!({}),
        ));
        cases.push(reject(
            "encoding_std_alphabet",
            TokenType::Contact,
            format!("{}+.{}", &p[..p.len() - 1], tok.split('.').nth(1).unwrap()),
            "Encoding",
            json!({}),
        ));
        cases.push(reject(
            "encoding_whitespace",
            TokenType::Contact,
            format!("{p} .{}", tok.split('.').nth(1).unwrap()),
            "Encoding",
            json!({}),
        ));
    }
    cases.push(reject(
        "parse_not_json",
        TokenType::Contact,
        sign_raw(&alice, TokenType::Contact, b"not json"),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_not_utf8",
        TokenType::Contact,
        sign_raw(&alice, TokenType::Contact, &[0xff, 0xfe, b'{', b'}']),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_json_array",
        TokenType::Contact,
        sign_raw(&alice, TokenType::Contact, b"[]"),
        "Parse",
        json!({}),
    ));
    let good = json_of(&c);
    let mutate = |from: &str, to: &str| good.replacen(from, to, 1);
    cases.push(reject(
        "parse_unknown_field",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"v\":1", "\"v\":1,\"x\":1").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_duplicate_field",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"v\":1", "\"v\":1,\"v\":1").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_duplicate_field_differing",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"v\":1", "\"v\":2,\"v\":1").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    let exp_s = format!("\"exp\":{}", c.exp);
    cases.push(reject(
        "parse_float_exp",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(&exp_s, &format!("{exp_s}.0")).as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_exponent_exp",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(&exp_s, "\"exp\":1.8e9").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_negative_exp",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(&exp_s, "\"exp\":-5").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_string_exp",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(&exp_s, &format!("\"exp\":\"{}\"", c.exp)).as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_huge_exp",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(&exp_s, "\"exp\":18446744073709551616").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_missing_field",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(",\"caps\":[\"chat\"]", "").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_null_field",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"caps\":[\"chat\"]", "\"caps\":null").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_unknown_cap",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"caps\":[\"chat\"]", "\"caps\":[\"root\"]").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_unknown_scope",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"scope\":\"send\"", "\"scope\":\"admin\"").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_scope_case",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate("\"scope\":\"send\"", "\"scope\":\"Send\"").as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_fp_wrong_length",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(
                &format!("\"sub\":\"{bfp}\""),
                &format!("\"sub\":\"{}\"", &bfp[1..]),
            )
            .as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_fp_uppercase",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(
                &format!("\"sub\":\"{bfp}\""),
                &format!("\"sub\":\"{}\"", bfp.to_uppercase()),
            )
            .as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_jti_wrong_length",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(
                &format!("\"jti\":\"{}\"", b64_encode(&[0x11; 16])),
                &format!("\"jti\":\"{}\"", b64_encode(&[0x11; 15])),
            )
            .as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "parse_key_padded_b64",
        TokenType::Contact,
        sign_raw(
            &alice,
            TokenType::Contact,
            mutate(
                &format!("\"iss_key\":\"{}\"", b64_encode(alice.public().as_bytes())),
                &format!("\"iss_key\":\"{}=\"", b64_encode(alice.public().as_bytes())),
            )
            .as_bytes(),
        ),
        "Parse",
        json!({}),
    ));
    {
        let mut x = contact(&alice, &bob);
        x.t = "invite".into();
        cases.push(reject(
            "wrong_type",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "WrongType",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.v = 2;
        cases.push(reject(
            "version_2",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Version",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.v = 0;
        cases.push(reject(
            "version_0",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Version",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.iss = carol.fingerprint();
        cases.push(reject(
            "key_binding_fp_mismatch",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "KeyBinding",
            json!({}),
        ));
        let bad = find_invalid_point();
        let mut x = contact(&alice, &bob);
        x.iss_key = Bytes(bad);
        x.iss = Fingerprint::from_bytes(
            Sha256::new()
                .chain_update([1u8])
                .chain_update(bad)
                .finalize()
                .into(),
        );
        cases.push(reject(
            "key_binding_not_on_curve",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "KeyBinding",
            json!({}),
        ));
        let mut nc = [0xffu8; 32];
        nc[0] = 0xed;
        nc[31] = 0x7f; // y = p: non-canonical encoding of y = 0 (a small-order point)
        let mut x = contact(&alice, &bob);
        x.iss_key = Bytes(nc);
        x.iss = Fingerprint::from_bytes(
            Sha256::new()
                .chain_update([1u8])
                .chain_update(nc)
                .finalize()
                .into(),
        );
        cases.push(reject(
            "key_binding_noncanonical_y_eq_p",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "KeyBinding",
            json!({}),
        ));
        let mut nc2 = [0u8; 32];
        nc2[0] = 1;
        nc2[31] = 0x80; // y = 1 with sign bit: x = 0 must have sign 0
        let mut x = contact(&alice, &bob);
        x.iss_key = Bytes(nc2);
        x.iss = Fingerprint::from_bytes(
            Sha256::new()
                .chain_update([1u8])
                .chain_update(nc2)
                .finalize()
                .into(),
        );
        cases.push(reject(
            "key_binding_noncanonical_x0_sign1",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "KeyBinding",
            json!({}),
        ));
        // small-order points, canonical encodings
        let weak: [(&str, [u8; 32]); 4] = {
            let mut id = [0u8; 32];
            id[0] = 1;
            let mut neg1 = [0xffu8; 32];
            neg1[0] = 0xec;
            neg1[31] = 0x7f;
            let zero = [0u8; 32];
            let mut o8 = [0u8; 32];
            o8.copy_from_slice(
                &hex::decode("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
                    .unwrap(),
            );
            [
                ("weak_key_identity", id),
                ("weak_key_order2", neg1),
                ("weak_key_order4", zero),
                ("weak_key_order8", o8),
            ]
        };
        for (name, kb) in weak {
            let mut x = contact(&alice, &bob);
            x.iss_key = Bytes(kb);
            x.iss = Fingerprint::from_bytes(
                Sha256::new()
                    .chain_update([1u8])
                    .chain_update(kb)
                    .finalize()
                    .into(),
            );
            // Signed by alice; the issuer key cannot sign, so the only question is which check fires first.
            cases.push(reject(
                name,
                TokenType::Contact,
                issue(&alice, TokenType::Contact, &x),
                "WeakKey",
                json!({}),
            ));
        }
    }
    {
        let mut t = tok.clone();
        let last = t.pop().unwrap();
        t.push(if last == 'A' { 'B' } else { 'A' });
        cases.push(reject(
            "signature_bit_flip",
            TokenType::Contact,
            t,
            "Signature",
            json!({}),
        ));
        cases.push(reject(
            "signature_wrong_domain",
            TokenType::Contact,
            issue(&alice, TokenType::Invite, &c),
            "Signature",
            json!({}),
        ));
        cases.push(reject(
            "signature_wrong_signer",
            TokenType::Contact,
            issue(&bob, TokenType::Contact, &c),
            "Signature",
            json!({}),
        ));
        let (p, _) = tok.split_once('.').unwrap();
        cases.push(reject(
            "signature_all_zero",
            TokenType::Contact,
            format!("{p}.{}", b64_encode(&[0u8; 64])),
            "Signature",
            json!({}),
        ));
        // S >= L (group order): non-canonical scalar
        let mut sig = *b64_decode(tok.split('.').nth(1).unwrap())
            .unwrap()
            .last_chunk::<64>()
            .unwrap();
        sig[63] |= 0x80;
        cases.push(reject(
            "signature_s_high_bit",
            TokenType::Contact,
            format!("{p}.{}", b64_encode(&sig)),
            "Signature",
            json!({}),
        ));
        // R = small-order point
        let mut sig2 = *b64_decode(tok.split('.').nth(1).unwrap())
            .unwrap()
            .last_chunk::<64>()
            .unwrap();
        sig2[..32].copy_from_slice(&{
            let mut id = [0u8; 32];
            id[0] = 1;
            id
        });
        cases.push(reject(
            "signature_r_small_order",
            TokenType::Contact,
            format!("{p}.{}", b64_encode(&sig2)),
            "Signature",
            json!({}),
        ));
        // payload modified after signing (semantic tamper)
        let tampered = mutate("\"scope\":\"send\"", "\"scope\":\"ctl\"");
        cases.push(reject(
            "signature_payload_tampered",
            TokenType::Contact,
            format!(
                "{}.{}",
                b64_encode(tampered.as_bytes()),
                tok.split('.').nth(1).unwrap()
            ),
            "Signature",
            json!({}),
        ));
    }
    {
        let mut x = contact(&alice, &bob);
        x.exp = NOW - 1;
        x.iat = NOW - 3600;
        cases.push(reject(
            "time_expired",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.exp = NOW;
        cases.push(reject(
            "time_expires_now",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.iat = NOW + 121;
        x.exp = NOW + 4000;
        cases.push(reject(
            "time_issued_in_future",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.iat = x.exp;
        cases.push(reject(
            "time_iat_eq_exp",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.iat = NOW - lifetime::CONTACT_S;
        x.exp = NOW + 1;
        cases.push(reject(
            "time_lifetime_too_long",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.iat = 0;
        x.exp = u64::MAX;
        cases.push(reject(
            "time_exp_u64_max",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Time",
            json!({}),
        ));
    }
    {
        cases.push(reject(
            "claims_iss_mismatch",
            TokenType::Contact,
            tok.clone(),
            "Claims",
            json!({"expect_iss": cfp}),
        ));
        cases.push(reject(
            "claims_sub_mismatch",
            TokenType::Contact,
            tok.clone(),
            "Claims",
            json!({"expect_sub": cfp}),
        ));
        let x = contact(&alice, &alice);
        cases.push(reject(
            "claims_self_grant",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Claims",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.caps = vec![Cap::Chat, Cap::Chat];
        cases.push(reject(
            "claims_duplicate_caps",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Claims",
            json!({}),
        ));
        let mut x = contact(&alice, &bob);
        x.scope = Scope::Ctl;
        x.caps = vec![Cap::Attach];
        cases.push(reject(
            "claims_ctl_with_attach",
            TokenType::Contact,
            issue(&alice, TokenType::Contact, &x),
            "Claims",
            json!({}),
        ));
    }

    // ---- cert
    let ce = cert(&ca, &alice);
    let ctok = issue(&ca, TokenType::Cert, &ce);
    cases.push(accept(
        "cert_ok",
        TokenType::Cert,
        ctok.clone(),
        json!({"sub": afp, "st": "claimed", "handle": "alice", "name": "alice", "acct_tag": "tag_01HZX"}),
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.st = AgentStatus::Locked;
    cases.push(accept(
        "cert_locked_ok",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        json!({"st": "locked"}),
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.name = "a".repeat(64);
    x.acct_tag = "é".repeat(64);
    cases.push(accept(
        "cert_max_name_acct_ok",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        json!({}),
        json!({"ca": "ca"}),
    ));
    cases.push(reject(
        "cert_wrong_ca",
        TokenType::Cert,
        ctok.clone(),
        "Signature",
        json!({"ca": "ctl"}),
    ));
    cases.push(reject(
        "cert_signed_by_subject",
        TokenType::Cert,
        issue(&alice, TokenType::Cert, &ce),
        "Signature",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.ek = Bytes([0x43; radaio_core::kem::EK_LEN]);
    cases.push(reject(
        "cert_ek_swapped_by_ca",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.jti = Bytes([0x23; 16]);
    cases.push(reject(
        "cert_ekb_replayed_new_jti",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.exp += 1;
    cases.push(reject(
        "cert_ekb_replayed_new_exp",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.ekb = Bytes(ek_binding(&bob, x.ek.as_bytes(), x.jti.as_bytes(), x.exp));
    cases.push(reject(
        "cert_ekb_by_other_key",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.sub = bob.fingerprint();
    cases.push(reject(
        "cert_sub_key_mismatch",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "KeyBinding",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.name = "a".repeat(65);
    cases.push(reject(
        "cert_name_too_long",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.name = String::new();
    cases.push(reject(
        "cert_name_empty",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.name = "al\u{0}ice".into();
    cases.push(reject(
        "cert_name_control_char",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.name = "al\u{85}ice".into();
    cases.push(reject(
        "cert_name_c1_control",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.handle = "a".repeat(33);
    cases.push(reject(
        "cert_handle_too_long",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.handle = String::new();
    cases.push(reject(
        "cert_handle_empty",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.acct_tag = "a".repeat(65);
    cases.push(reject(
        "cert_acct_too_long",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Claims",
        json!({"ca": "ca"}),
    ));
    let good_cert = json_of(&ce);
    cases.push(reject(
        "cert_bad_status",
        TokenType::Cert,
        sign_raw(
            &ca,
            TokenType::Cert,
            good_cert
                .replacen("\"st\":\"claimed\"", "\"st\":\"admin\"", 1)
                .as_bytes(),
        ),
        "Parse",
        json!({"ca": "ca"}),
    ));
    let mut x = cert(&ca, &alice);
    x.iat = NOW - lifetime::CERT_S;
    x.exp = NOW + 1;
    x.ekb = Bytes(ek_binding(&alice, x.ek.as_bytes(), x.jti.as_bytes(), x.exp));
    cases.push(reject(
        "cert_lifetime_too_long",
        TokenType::Cert,
        issue(&ca, TokenType::Cert, &x),
        "Time",
        json!({"ca": "ca"}),
    ));
    cases.push(reject(
        "cert_given_contact",
        TokenType::Cert,
        tok.clone(),
        "Parse",
        json!({"ca": "ca"}),
    ));

    // ---- invite
    let iv = invite(&alice);
    let itok = issue(&alice, TokenType::Invite, &iv);
    cases.push(accept(
        "invite_ok",
        TokenType::Invite,
        itok.clone(),
        json!({"iss": afp, "sub": "*", "scope": "invite"}),
        json!({}),
    ));
    let mut x = invite(&alice);
    x.sub.clone_from(&bfp);
    cases.push(reject(
        "invite_sub_not_star",
        TokenType::Invite,
        issue(&alice, TokenType::Invite, &x),
        "Claims",
        json!({}),
    ));
    let mut x = invite(&alice);
    x.scope = "send".into();
    cases.push(reject(
        "invite_scope_wrong",
        TokenType::Invite,
        issue(&alice, TokenType::Invite, &x),
        "Claims",
        json!({}),
    ));
    let mut x = invite(&alice);
    x.exp = NOW + lifetime::INVITE_S + 1;
    x.iat = NOW;
    cases.push(reject(
        "invite_lifetime_too_long",
        TokenType::Invite,
        issue(&alice, TokenType::Invite, &x),
        "Time",
        json!({}),
    ));
    cases.push(reject(
        "invite_given_contact",
        TokenType::Invite,
        tok.clone(),
        "Parse",
        json!({}),
    ));
    cases.push(reject(
        "contact_given_invite",
        TokenType::Contact,
        itok.clone(),
        "Parse",
        json!({}),
    ));

    // ---- opproof
    let op = opproof(&daemon, Some(alice.fingerprint()));
    let otok = issue(&ctl, TokenType::OpProof, &op);
    cases.push(accept(
        "opproof_ok",
        TokenType::OpProof,
        otok.clone(),
        json!({"aud": dfp, "action": "approve_pair", "contact_fp": afp, "generation": 3}),
        json!({"aud": dfp, "keys": ctl_keys}),
    ));
    let op2 = opproof(&daemon, None);
    cases.push(accept(
        "opproof_no_contact_ok",
        TokenType::OpProof,
        issue(&ctl, TokenType::OpProof, &op2),
        json!({"contact_fp": null}),
        json!({"aud": dfp, "keys": ctl_keys}),
    ));
    cases.push(reject(
        "opproof_unknown_kid",
        TokenType::OpProof,
        otok.clone(),
        "UnknownKey",
        json!({"aud": dfp, "keys": [{"kid": "k2", "key": "ctl"}]}),
    ));
    cases.push(reject(
        "opproof_no_keys",
        TokenType::OpProof,
        otok.clone(),
        "UnknownKey",
        json!({"aud": dfp, "keys": []}),
    ));
    cases.push(reject(
        "opproof_wrong_key_for_kid",
        TokenType::OpProof,
        otok.clone(),
        "Signature",
        json!({"aud": dfp, "keys": [{"kid": "k1", "key": "alice"}]}),
    ));
    cases.push(reject(
        "opproof_wrong_aud",
        TokenType::OpProof,
        otok.clone(),
        "Claims",
        json!({"aud": afp, "keys": ctl_keys}),
    ));
    let mut x = opproof(&daemon, None);
    x.exp = NOW + lifetime::OPPROOF_S + 1;
    x.iat = NOW;
    cases.push(reject(
        "opproof_lifetime_too_long",
        TokenType::OpProof,
        issue(&ctl, TokenType::OpProof, &x),
        "Time",
        json!({"aud": dfp, "keys": ctl_keys}),
    ));
    let mut x = opproof(&daemon, None);
    x.action = "a".repeat(33);
    cases.push(reject(
        "opproof_action_too_long",
        TokenType::OpProof,
        issue(&ctl, TokenType::OpProof, &x),
        "Claims",
        json!({"aud": dfp, "keys": ctl_keys}),
    ));
    let mut x = opproof(&daemon, None);
    x.kid = "a".repeat(33);
    cases.push(reject(
        "opproof_kid_too_long",
        TokenType::OpProof,
        issue(&ctl, TokenType::OpProof, &x),
        "Claims",
        json!({"aud": dfp, "keys": ctl_keys}),
    ));
    let good_op = json_of(&op);
    // `null` and absent mean the same thing: no contact.
    cases.push(accept(
        "opproof_contact_fp_null_ok",
        TokenType::OpProof,
        sign_raw(
            &ctl,
            TokenType::OpProof,
            good_op
                .replacen(
                    &format!("\"contact_fp\":\"{afp}\""),
                    "\"contact_fp\":null",
                    1,
                )
                .as_bytes(),
        ),
        json!({"contact_fp": null}),
        json!({"aud": dfp, "keys": ctl_keys}),
    ));

    let tokens: Vec<Value> = cases
        .iter()
        .map(|c| {
            let mut v = json!({
                "name": c.name,
                "type": c.t.as_str(),
                "token": c.token,
                "now": NOW,
            });
            let obj = v.as_object_mut().unwrap();
            for (k, val) in c.extra.as_object().unwrap() {
                obj.insert(k.clone(), val.clone());
            }
            match &c.expect {
                Ok(claims) => {
                    obj.insert("expect".into(), json!("accept"));
                    obj.insert("claims".into(), claims.clone());
                }
                Err(reason) => {
                    obj.insert("expect".into(), json!("reject"));
                    obj.insert("reason".into(), json!(reason));
                }
            }
            v
        })
        .collect();
    let mut names: Vec<&str> = cases.iter().map(|c| c.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), cases.len(), "duplicate case names");
    fs::write(
        out.join("tokens.json"),
        serde_json::to_string_pretty(&tokens).unwrap(),
    )
    .unwrap();

    // ---- auth.json
    let sn = [0xa1u8; 32];
    let cn = [0xb2u8; 32];
    let ch: [u8; 32] = Sha256::digest(ctok.as_bytes()).into();
    let sig = sign_auth(&alice, "relay-us-1", &sn, &cn, &ch).unwrap();
    let mk = |name: &str,
              key: &str,
              relay_id: &str,
              sn: [u8; 32],
              cn: [u8; 32],
              ch: [u8; 32],
              sig: [u8; 64],
              expect: &str| {
        json!({
            "name": name, "key": key, "relay_id": relay_id,
            "server_nonce": b64_encode(&sn), "client_nonce": b64_encode(&cn), "cert_sha256": b64_encode(&ch),
            "sig": b64_encode(&sig), "expect": expect,
        })
    };
    let mut flipped = sig;
    flipped[0] ^= 1;
    let long_id = "r".repeat(64);
    let sig_long = sign_auth(&alice, &long_id, &sn, &cn, &ch).unwrap();
    let auth = vec![
        mk("auth_ok", "alice", "relay-us-1", sn, cn, ch, sig, "accept"),
        mk(
            "auth_max_relay_id_ok",
            "alice",
            &long_id,
            sn,
            cn,
            ch,
            sig_long,
            "accept",
        ),
        mk(
            "auth_wrong_key",
            "bob",
            "relay-us-1",
            sn,
            cn,
            ch,
            sig,
            "reject",
        ),
        mk(
            "auth_wrong_relay_id",
            "alice",
            "relay-us-2",
            sn,
            cn,
            ch,
            sig,
            "reject",
        ),
        mk(
            "auth_relay_id_prefix_confusion",
            "alice",
            "relay-us-",
            sn,
            cn,
            ch,
            sig,
            "reject",
        ),
        mk(
            "auth_wrong_server_nonce",
            "alice",
            "relay-us-1",
            [0u8; 32],
            cn,
            ch,
            sig,
            "reject",
        ),
        mk(
            "auth_wrong_client_nonce",
            "alice",
            "relay-us-1",
            sn,
            [0u8; 32],
            ch,
            sig,
            "reject",
        ),
        mk(
            "auth_wrong_cert_hash",
            "alice",
            "relay-us-1",
            sn,
            cn,
            [0u8; 32],
            sig,
            "reject",
        ),
        mk(
            "auth_sig_bit_flip",
            "alice",
            "relay-us-1",
            sn,
            cn,
            ch,
            flipped,
            "reject",
        ),
        mk(
            "auth_empty_relay_id",
            "alice",
            "",
            sn,
            cn,
            ch,
            sig,
            "reject",
        ),
    ];
    fs::write(
        out.join("auth.json"),
        serde_json::to_string_pretty(&auth).unwrap(),
    )
    .unwrap();

    // ---- requests.json (signed control-plane requests)
    let mut reqs: Vec<Value> = Vec::new();
    let mut push_req = |name: &str,
                        t: &str,
                        r: &SignedRequest,
                        key_for_fp: Option<&str>,
                        expect: &str,
                        reason: Option<&str>,
                        claims: Value| {
        let mut v = json!({"name": name, "type": t, "body": r.body, "sig": r.sig, "now": NOW, "expect": expect});
        let o = v.as_object_mut().unwrap();
        if let Some(k) = key_for_fp {
            o.insert("key_for_fp".into(), json!(k));
        }
        if let Some(rs) = reason {
            o.insert("reason".into(), json!(rs));
        }
        if expect == "accept" {
            o.insert("claims".into(), claims);
        }
        reqs.push(v);
    };
    let pow_nonce = [0x66u8; 16];
    let pow_solution = radaio_core::pow::solve(&pow_nonce, 8).unwrap();
    let reg = request::register(&alice, "alice", "Alice", pow_nonce, pow_solution, NOW - 5);
    push_req(
        "register_ok",
        "register",
        &reg,
        None,
        "accept",
        None,
        json!({"handle": "alice", "name": "Alice", "fp": afp}),
    );
    let mut bad_sig = reg.clone();
    bad_sig.sig = b64_encode(&[0u8; 64]);
    push_req(
        "register_bad_sig",
        "register",
        &bad_sig,
        None,
        "reject",
        Some("Signature"),
        json!({}),
    );
    let mut short_sig = reg.clone();
    short_sig.sig = b64_encode(&[0u8; 63]);
    push_req(
        "register_sig_63",
        "register",
        &short_sig,
        None,
        "reject",
        Some("Shape"),
        json!({}),
    );
    let mut bad_body = reg.clone();
    bad_body.body = format!("{}=", reg.body);
    push_req(
        "register_body_padding",
        "register",
        &bad_body,
        None,
        "reject",
        Some("Encoding"),
        json!({}),
    );
    let stale = request::register(&alice, "alice", "Alice", pow_nonce, pow_solution, NOW - 301);
    push_req(
        "register_stale",
        "register",
        &stale,
        None,
        "reject",
        Some("Time"),
        json!({}),
    );
    let future = request::register(&alice, "alice", "Alice", pow_nonce, pow_solution, NOW + 121);
    push_req(
        "register_future",
        "register",
        &future,
        None,
        "reject",
        Some("Time"),
        json!({}),
    );
    let long_name = request::register(
        &alice,
        "alice",
        &"n".repeat(65),
        pow_nonce,
        pow_solution,
        NOW,
    );
    push_req(
        "register_name_too_long",
        "register",
        &long_name,
        None,
        "reject",
        Some("Claims"),
        json!({}),
    );
    let ctrl_name = request::register(&alice, "alice", "a\u{7}b", pow_nonce, pow_solution, NOW);
    push_req(
        "register_name_control",
        "register",
        &ctrl_name,
        None,
        "reject",
        Some("Claims"),
        json!({}),
    );
    let unicode_name = request::register(
        &alice,
        "alice",
        &"名".repeat(64),
        pow_nonce,
        pow_solution,
        NOW,
    );
    push_req(
        "register_name_64_cjk_ok",
        "register",
        &unicode_name,
        None,
        "accept",
        None,
        json!({"name": "名".repeat(64)}),
    );
    let wrong_t = request::sign(
        &alice,
        "register",
        &json!({"t":"certreq","v":1,"identity_key": b64_encode(alice.public().as_bytes()),"handle":"alice","name":"a","pow_nonce": b64_encode(&pow_nonce),"pow_solution": b64_encode(&pow_solution),"ts": NOW}),
    );
    push_req(
        "register_wrong_type",
        "register",
        &wrong_t,
        None,
        "reject",
        Some("WrongType"),
        json!({}),
    );
    let unknown_field = request::sign(
        &alice,
        "register",
        &json!({"t":"register","v":1,"identity_key": b64_encode(alice.public().as_bytes()),"handle":"alice","name":"a","pow_nonce": b64_encode(&pow_nonce),"pow_solution": b64_encode(&pow_solution),"ts": NOW, "x": 1}),
    );
    push_req(
        "register_unknown_field",
        "register",
        &unknown_field,
        None,
        "reject",
        Some("Parse"),
        json!({}),
    );
    let weak = {
        let mut id = [0u8; 32];
        id[0] = 1;
        request::sign(
            &alice,
            "register",
            &json!({"t":"register","v":1,"identity_key": b64_encode(&id),"handle":"alice","name":"a","pow_nonce": b64_encode(&pow_nonce),"pow_solution": b64_encode(&pow_solution),"ts": NOW}),
        )
    };
    push_req(
        "register_weak_key",
        "register",
        &weak,
        None,
        "reject",
        Some("WeakKey"),
        json!({}),
    );
    let big = request::sign(
        &alice,
        "register",
        &json!({"t":"register","v":1,"identity_key": b64_encode(alice.public().as_bytes()),"handle":"alice","name":"a".repeat(5000),"pow_nonce": b64_encode(&pow_nonce),"pow_solution": b64_encode(&pow_solution),"ts": NOW}),
    );
    push_req(
        "register_too_long",
        "register",
        &big,
        None,
        "reject",
        Some("TooLong"),
        json!({}),
    );

    let cr = request::certreq(
        &alice,
        [0x42u8; radaio_core::kem::EK_LEN],
        [0x77u8; 16],
        NOW + 24 * 3600,
        NOW - 5,
    );
    push_req(
        "certreq_ok",
        "certreq",
        &cr,
        Some("alice"),
        "accept",
        None,
        json!({"fp": afp, "exp": NOW + 24 * 3600}),
    );
    push_req(
        "certreq_unknown_fp",
        "certreq",
        &cr,
        None,
        "reject",
        Some("UnknownKey"),
        json!({}),
    );
    push_req(
        "certreq_wrong_key_on_file",
        "certreq",
        &cr,
        Some("bob"),
        "reject",
        Some("Signature"),
        json!({}),
    );
    let cr_long = request::certreq(
        &alice,
        [0x42u8; radaio_core::kem::EK_LEN],
        [0x77u8; 16],
        NOW + 24 * 3600 + 121,
        NOW,
    );
    push_req(
        "certreq_exp_too_far",
        "certreq",
        &cr_long,
        Some("alice"),
        "reject",
        Some("Time"),
        json!({}),
    );
    let cr_past = request::certreq(
        &alice,
        [0x42u8; radaio_core::kem::EK_LEN],
        [0x77u8; 16],
        NOW - 1,
        NOW,
    );
    push_req(
        "certreq_exp_past",
        "certreq",
        &cr_past,
        Some("alice"),
        "reject",
        Some("Time"),
        json!({}),
    );
    let cr_bad_ekb = {
        let ekb = bob.sign(
            radaio_core::token::EKB_DOMAIN,
            &radaio_core::token::ekb_message(
                &[0x42u8; radaio_core::kem::EK_LEN],
                &[0x77u8; 16],
                NOW + 3600,
            ),
        );
        request::sign(
            &alice,
            "certreq",
            &json!({"t":"certreq","v":1,"fp": afp,"ek": b64_encode(&[0x42u8; radaio_core::kem::EK_LEN]),"ekb": b64_encode(&ekb),"jti": b64_encode(&[0x77u8; 16]),"exp": NOW + 3600,"ts": NOW}),
        )
    };
    push_req(
        "certreq_ekb_other_key",
        "certreq",
        &cr_bad_ekb,
        Some("alice"),
        "reject",
        Some("Claims"),
        json!({}),
    );
    let cr_ekb_other_exp = {
        let ekb = alice.sign(
            radaio_core::token::EKB_DOMAIN,
            &radaio_core::token::ekb_message(
                &[0x42u8; radaio_core::kem::EK_LEN],
                &[0x77u8; 16],
                NOW + 3601,
            ),
        );
        request::sign(
            &alice,
            "certreq",
            &json!({"t":"certreq","v":1,"fp": afp,"ek": b64_encode(&[0x42u8; radaio_core::kem::EK_LEN]),"ekb": b64_encode(&ekb),"jti": b64_encode(&[0x77u8; 16]),"exp": NOW + 3600,"ts": NOW}),
        )
    };
    push_req(
        "certreq_ekb_other_exp",
        "certreq",
        &cr_ekb_other_exp,
        Some("alice"),
        "reject",
        Some("Claims"),
        json!({}),
    );
    let cr_given_register = SignedRequest {
        body: reg.body.clone(),
        sig: reg.sig.clone(),
    };
    push_req(
        "certreq_given_register",
        "certreq",
        &cr_given_register,
        Some("alice"),
        "reject",
        Some("Parse"),
        json!({}),
    );
    fs::write(
        out.join("requests.json"),
        serde_json::to_string_pretty(&reqs).unwrap(),
    )
    .unwrap();

    println!(
        "wrote {} keys, {} token cases, {} auth cases, {} request cases to {}",
        keys.len(),
        tokens.len(),
        auth.len(),
        reqs.len(),
        out.display()
    );
}
