#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "test support code"
)]
//! Runs the cross-language vector suite in `vectors/v1/` against this crate. The service's `ExUnit` suite runs the same
//! files; a case that passes here and fails there (or the reverse) is an acceptance divergence to fix before shipping.

use radaio_core::auth::verify_auth;
use radaio_core::encoding::b64_decode;
use radaio_core::fp::Fingerprint;
use radaio_core::identity::{IdentityKey, IdentityPublic};
use radaio_core::request::{verify_certreq, verify_register, SignedRequest};
use radaio_core::token::{verify_cert, verify_contact, verify_invite, verify_opproof, TokenError};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

/// `vectors/v1`, found by walking up from this crate: `../vectors` in the published repository, `../../vectors` in
/// the monorepo next to the service.
fn vectors_dir() -> PathBuf {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        let candidate = dir.join("vectors/v1");
        if candidate.is_dir() {
            return candidate;
        }
        assert!(
            dir.pop(),
            "vectors/v1 not found above {}",
            env!("CARGO_MANIFEST_DIR")
        );
    }
}

fn load(name: &str) -> Vec<Value> {
    let p = vectors_dir().join(name);
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| {
        panic!(
            "{}: {e} (run `cargo run -p radaio-core --example gen_vectors`)",
            p.display()
        )
    });
    serde_json::from_str(&s).unwrap()
}

fn keys() -> HashMap<String, IdentityKey> {
    load("keys.json")
        .into_iter()
        .map(|k| {
            let seed: [u8; 32] = hex::decode(k["seed_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            (
                k["name"].as_str().unwrap().to_string(),
                IdentityKey::from_seed(seed),
            )
        })
        .collect()
}

fn category(e: &TokenError) -> &'static str {
    match e {
        TokenError::TooLong => "TooLong",
        TokenError::Shape => "Shape",
        TokenError::Encoding => "Encoding",
        TokenError::Parse => "Parse",
        TokenError::WrongType => "WrongType",
        TokenError::Version => "Version",
        TokenError::KeyBinding => "KeyBinding",
        TokenError::WeakKey => "WeakKey",
        TokenError::Signature => "Signature",
        TokenError::Time(_) => "Time",
        TokenError::Claims(_) => "Claims",
        TokenError::UnknownKey => "UnknownKey",
    }
}

fn b32(b: &[u8; 32]) -> String {
    radaio_core::encoding::b32_encode(b)
}

#[test]
fn keys_match() {
    for k in load("keys.json") {
        let seed: [u8; 32] = hex::decode(k["seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let id = IdentityKey::from_seed(seed);
        assert_eq!(
            radaio_core::encoding::b64_encode(id.public().as_bytes()),
            k["ed_pub"].as_str().unwrap(),
            "{}",
            k["name"]
        );
        assert_eq!(
            id.fingerprint().to_string(),
            k["fp"].as_str().unwrap(),
            "{}",
            k["name"]
        );
        assert_eq!(
            id.fingerprint().safety_number(),
            k["safety_number"].as_str().unwrap(),
            "{}",
            k["name"]
        );
    }
}

#[test]
fn token_vectors() {
    let keys = keys();
    let mut failures = Vec::new();
    for c in load("tokens.json") {
        let name = c["name"].as_str().unwrap();
        let token = c["token"].as_str().unwrap();
        let now = c["now"].as_u64().unwrap();
        let fp_of = |v: &Value| v.as_str().map(|s| Fingerprint::parse(s).unwrap());
        let result: Result<Value, TokenError> = match c["type"].as_str().unwrap() {
            "contact" => {
                let ei = fp_of(&c["expect_iss"]);
                let es = fp_of(&c["expect_sub"]);
                verify_contact(token, ei.as_ref(), es.as_ref(), now)
                    .map(|v| serde_json::to_value(&v.claims).unwrap())
            }
            "cert" => {
                let ca = keys[c["ca"].as_str().unwrap()].public();
                verify_cert(token, &ca, now).map(|v| serde_json::to_value(&v.claims).unwrap())
            }
            "invite" => verify_invite(token, now).map(|v| serde_json::to_value(&v.claims).unwrap()),
            "opproof" => {
                let aud = fp_of(&c["aud"]).unwrap();
                let ks: Vec<(String, IdentityPublic)> = c["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| {
                        (
                            k["kid"].as_str().unwrap().to_string(),
                            keys[k["key"].as_str().unwrap()].public(),
                        )
                    })
                    .collect();
                verify_opproof(token, &ks, &aud, now)
                    .map(|v| serde_json::to_value(&v.claims).unwrap())
            }
            other => panic!("unknown type {other}"),
        };
        match (c["expect"].as_str().unwrap(), result) {
            ("accept", Ok(claims)) => {
                for (k, want) in c["claims"].as_object().unwrap() {
                    let got = claims.get(k).cloned().unwrap_or(Value::Null);
                    if &got != want {
                        failures.push(format!("{name}: claim {k} = {got} want {want}"));
                    }
                }
            }
            ("accept", Err(e)) => failures.push(format!("{name}: expected accept, got {e:?}")),
            ("reject", Ok(_)) => failures.push(format!(
                "{name}: expected reject ({}), got accept",
                c["reason"]
            )),
            ("reject", Err(e)) => {
                if category(&e) != c["reason"].as_str().unwrap() {
                    failures.push(format!("{name}: expected {}, got {e:?}", c["reason"]));
                }
            }
            (x, _) => panic!("bad expect {x}"),
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn auth_vectors() {
    let keys = keys();
    for c in load("auth.json") {
        let name = c["name"].as_str().unwrap();
        let pk = keys[c["key"].as_str().unwrap()].public();
        let b = |k: &str| -> Vec<u8> { b64_decode(c[k].as_str().unwrap()).unwrap() };
        let sn: [u8; 32] = b("server_nonce").try_into().unwrap();
        let cn: [u8; 32] = b("client_nonce").try_into().unwrap();
        let ch: [u8; 32] = b("cert_sha256").try_into().unwrap();
        let sig: [u8; 64] = b("sig").try_into().unwrap();
        let ok = verify_auth(&pk, c["relay_id"].as_str().unwrap(), &sn, &cn, &ch, &sig);
        assert_eq!(ok, c["expect"] == "accept", "{name}");
    }
    let _ = b32; // keep helper for future fp vectors
}

#[test]
fn request_vectors() {
    let keys = keys();
    let mut failures = Vec::new();
    for c in load("requests.json") {
        let name = c["name"].as_str().unwrap();
        let req = SignedRequest {
            body: c["body"].as_str().unwrap().to_string(),
            sig: c["sig"].as_str().unwrap().to_string(),
        };
        let now = c["now"].as_u64().unwrap();
        let result: Result<Value, TokenError> = match c["type"].as_str().unwrap() {
            "register" => verify_register(&req, now).map(|(cl, fp)| {
                let mut v = serde_json::to_value(&cl).unwrap();
                v["fp"] = Value::String(fp.to_string());
                v
            }),
            "certreq" => {
                let on_file = c["key_for_fp"].as_str().map(|k| keys[k].public());
                verify_certreq(&req, |_| on_file, now).map(|cl| serde_json::to_value(&cl).unwrap())
            }
            other => panic!("unknown type {other}"),
        };
        match (c["expect"].as_str().unwrap(), result) {
            ("accept", Ok(claims)) => {
                for (k, want) in c["claims"].as_object().unwrap() {
                    let got = claims.get(k).cloned().unwrap_or(Value::Null);
                    if &got != want {
                        failures.push(format!("{name}: claim {k} = {got} want {want}"));
                    }
                }
            }
            ("accept", Err(e)) => failures.push(format!("{name}: expected accept, got {e:?}")),
            ("reject", Ok(_)) => failures.push(format!(
                "{name}: expected reject ({}), got accept",
                c["reason"]
            )),
            ("reject", Err(e)) => {
                if category(&e) != c["reason"].as_str().unwrap() {
                    failures.push(format!("{name}: expected {}, got {e:?}", c["reason"]));
                }
            }
            (x, _) => panic!("bad expect {x}"),
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn envelope_vectors() {
    use radaio_core::envelope::{open, Envelope, Header, OpenError};
    use radaio_core::kem::EncSecret;
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(vectors_dir().join("envelope.json")).expect("envelope.json"),
    )
    .unwrap();
    let keys = keys();
    for h in v["headers"].as_array().unwrap() {
        let hdr = Header {
            from: Fingerprint::parse(h["from"].as_str().unwrap()).unwrap(),
            to: Fingerprint::parse(h["to"].as_str().unwrap()).unwrap(),
            id: b64_decode(h["id"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            ekid: b64_decode(h["ekid"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            ts: h["ts"].as_u64().unwrap(),
            ttl_s: h["ttl_s"].as_u64().unwrap() as u32,
            token_sha256: hex::decode(h["token_sha256"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        assert_eq!(
            hex::encode(hdr.to_bytes()),
            h["bytes_hex"].as_str().unwrap(),
            "{}",
            h["name"]
        );
        assert_eq!(Header::parse(&hdr.to_bytes()).unwrap(), hdr);
    }
    for c in v["sealed"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let env: Envelope = serde_json::from_value(c["frame"].clone()).unwrap();
        let sender = keys
            .values()
            .find(|k| k.fingerprint().to_string() == c["sender"].as_str().unwrap())
            .unwrap()
            .public();
        let secrets: Vec<EncSecret> = c["recipient_enc_seeds_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                EncSecret::from_seed(
                    hex::decode(s.as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            })
            .collect();
        let refs: Vec<&EncSecret> = secrets.iter().collect();
        let me = Fingerprint::parse(c["me"].as_str().unwrap()).unwrap();
        let got = open(&me, &refs, &sender, &env, c["now"].as_u64().unwrap());
        if c["expect"]["ok"].as_bool().unwrap() {
            assert_eq!(
                String::from_utf8(got.unwrap_or_else(|e| panic!("{name}: {e:?}"))).unwrap(),
                c["expect"]["body"].as_str().unwrap(),
                "{name}"
            );
        } else {
            let reason = c["expect"]["reason"].as_str().unwrap();
            let e = got.err().unwrap_or_else(|| panic!("{name}: opened"));
            assert_eq!(format!("{e:?}"), reason, "{name}");
            let _: OpenError = e;
        }
    }
}
