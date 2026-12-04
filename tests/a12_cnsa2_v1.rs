#![allow(clippy::field_reassign_with_default)]

use base64::{Engine, engine::general_purpose::STANDARD};
use ml_dsa::{Keypair as MlDsaKeypair, MlDsa87, SigningKey as MlDsaSigningKey};
use p384::ecdsa::signature::Signer as P384Signer;
use r5e_verify_rs::provenance_v2::{
    DigestBytes, Finding, HashAlg, SUITE_CNSA2_V1, Suite, VerifyOptions,
    canonical::{bytes_ref_for, encode_canonical_json, evidence_ref_for},
    crypto::{DSSE_PAYLOAD_TYPE_V2, compute_keyid_for_suite, dsse_pae, merkle_root_for},
    verify_bundle_bytes, verify_bundle_value,
    wasm_ffi::verify_v2_ffi_bytes,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

struct MlKey {
    sk: MlDsaSigningKey<MlDsa87>,
    pk: Vec<u8>,
    keyid: String,
}

impl MlKey {
    fn from_seed(byte: u8) -> Self {
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&ml_dsa::B32::from([byte; 32]));
        let pk = sk.verifying_key().encode().to_vec();
        let keyid = compute_keyid_for_suite("ml-dsa-87", &pk, Suite::Cnsa2V1).unwrap();
        Self { sk, pk, keyid }
    }

    fn key_json(&self) -> Value {
        json!({
            "keyid": self.keyid,
            "algorithm": "ml-dsa-87",
            "bytes": STANDARD.encode(&self.pk),
        })
    }

    fn key_bytes_obj(&self) -> Value {
        json!({
            "algorithm": "ml-dsa-87",
            "bytes": STANDARD.encode(&self.pk),
        })
    }

    fn sign_payload(&self, payload_bytes: &[u8]) -> Value {
        let pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, payload_bytes);
        let sig = self
            .sk
            .expanded_key()
            .sign_deterministic(&pae, &[])
            .unwrap();
        json!({
            "keyid": self.keyid,
            "sig": STANDARD.encode(sig.encode().as_slice()),
        })
    }

    fn sign_payload_external_mu(&self, payload_bytes: &[u8]) -> Value {
        let pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, payload_bytes);
        let mu = self
            .sk
            .verifying_key()
            .compute_mu(
                |h| {
                    ml_dsa::signature::digest::Update::update(h, &pae);
                    Ok(())
                },
                &[],
            )
            .unwrap();
        let sig = self.sk.expanded_key().sign_mu_deterministic(&mu);
        json!({
            "keyid": self.keyid,
            "sig": STANDARD.encode(sig.encode().as_slice()),
        })
    }
}

struct Es384Key {
    sk: p384::ecdsa::SigningKey,
    pk: Vec<u8>,
    keyid: String,
}

impl Es384Key {
    fn from_seed(byte: u8) -> Self {
        let mut scalar = [0u8; 48];
        scalar[47] = byte.max(1);
        scalar[0] = byte.max(1);
        let sk = p384::ecdsa::SigningKey::from_bytes((&scalar).into()).unwrap();
        let pk = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let keyid = compute_keyid_for_suite("es384", &pk, Suite::Cnsa2V1).unwrap();
        Self { sk, pk, keyid }
    }

    fn key_json(&self) -> Value {
        json!({
            "keyid": self.keyid,
            "algorithm": "es384",
            "bytes": STANDARD.encode(&self.pk),
        })
    }

    fn key_bytes_obj(&self) -> Value {
        json!({
            "algorithm": "es384",
            "bytes": STANDARD.encode(&self.pk),
        })
    }

    fn sign_payload(&self, payload_bytes: &[u8]) -> Value {
        let pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, payload_bytes);
        let sig: p384::ecdsa::Signature = self.sk.sign(&pae);
        let sig = sig.normalize_s().unwrap_or(sig);
        json!({
            "keyid": self.keyid,
            "sig": STANDARD.encode(sig.to_bytes().as_slice()),
        })
    }
}

enum SignerKey<'a> {
    Ml(&'a MlKey),
    Es384(&'a Es384Key),
}

impl<'a> SignerKey<'a> {
    fn sign_payload(&self, payload_bytes: &[u8]) -> Value {
        match self {
            Self::Ml(k) => k.sign_payload(payload_bytes),
            Self::Es384(k) => k.sign_payload(payload_bytes),
        }
    }
}

fn make_hash_neutral_defs() -> BTreeMap<String, (String, Value)> {
    let raw_defs: Vec<(&str, &str)> = vec![
        (
            "provenance.r5e.io/v2/ChainStarted",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ChainStarted.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Deployment",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Deployment.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RootsChanged",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RootsChanged.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RootChangeApproval",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RootChangeApproval.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/DefinitionPublished",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/DefinitionPublished.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Endorsement",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Endorsement.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Revocation",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Revocation.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/EpochSeal",
            include_str!("../vendor/provenance-v2/definitions/provenance.r5e.io/v2/EpochSeal.json"),
        ),
        (
            "provenance.r5e.io/v2/Checkpoint",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Checkpoint.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Observation",
            include_str!(
                "../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Observation.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Badge",
            include_str!("../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Badge.json"),
        ),
    ];

    let mut out = BTreeMap::new();
    for (kp, raw) in raw_defs {
        let bytes = raw.as_bytes();
        let bref = bytes_ref_for(bytes, HashAlg::Sha384);
        let blob = json!({
            "ref": bref,
            "base64": STANDARD.encode(bytes),
        });
        out.insert(kp.to_string(), (bref, blob));
    }
    out
}

fn make_blob_384(val: &Value) -> (String, Value) {
    let bytes = encode_canonical_json(val).unwrap().into_bytes();
    let r = bytes_ref_for(&bytes, HashAlg::Sha384);
    (
        r.clone(),
        json!({
            "ref": r,
            "base64": STANDARD.encode(&bytes),
        }),
    )
}

fn make_record_384(payload: &Value, signers: &[SignerKey<'_>]) -> (String, Value) {
    let bytes = encode_canonical_json(payload).unwrap().into_bytes();
    let r = evidence_ref_for(&bytes, HashAlg::Sha384);
    let sigs: Vec<Value> = signers.iter().map(|k| k.sign_payload(&bytes)).collect();
    (
        r.clone(),
        json!({
            "ref": r,
            "envelope": {
                "payloadType": DSSE_PAYLOAD_TYPE_V2,
                "payload": STANDARD.encode(&bytes),
                "signatures": sigs,
            }
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn make_seal_and_manifest(
    sealer: &MlKey,
    stream_sealed: &str,
    first_seq: i64,
    last_seq: i64,
    event_refs: &[&str],
    seal_seq: i64,
    prev_seal_rec: Option<&str>,
    prev_epoch_seal: Option<&str>,
    captured_at: &str,
    profile_ref: &str,
    seal_sref: &str,
) -> (String, Value, Value) {
    let manifest_val = json!({
        "format": "r5e.provenance-epoch/v2",
        "events": event_refs,
    });
    let (manifest_ref, manifest_blob) = make_blob_384(&manifest_val);
    let leaves: Vec<DigestBytes> = event_refs
        .iter()
        .map(|er| DigestBytes::parse_ref_digest(er, "evidence", HashAlg::Sha384).unwrap())
        .collect();
    let root_tagged = merkle_root_for(HashAlg::Sha384, &leaves).to_tagged();
    let mut body = json!({
        "stream": stream_sealed,
        "firstSeq": first_seq,
        "lastSeq": last_seq,
        "root": root_tagged,
        "manifestRef": manifest_ref,
    });
    if let Some(ps) = prev_epoch_seal {
        body["previousSeal"] = json!(ps);
    }
    let payload = json!({
        "apiVersion": "provenance.r5e.io/v2",
        "kind": "EpochSeal",
        "schemaRef": seal_sref,
        "profileRef": profile_ref,
        "issuer": sealer.keyid,
        "actor": "urn:r5e:actor:sealer",
        "stream": "urn:r5e:stream:demo:seals",
        "seq": seal_seq,
        "previous": prev_seal_rec,
        "capturedAt": captured_at,
        "body": body,
    });
    let (sref, srec) = make_record_384(&payload, &[SignerKey::Ml(sealer)]);
    (sref, srec, manifest_blob)
}

fn make_profile(
    defs: &BTreeMap<String, (String, Value)>,
    issuers: &[&str],
    sealers: &[&str],
) -> (String, Value) {
    let mut schemas = serde_json::Map::new();
    for (kp, (bref, _)) in defs {
        schemas.insert(kp.clone(), json!(bref));
    }
    let prof = json!({
        "format": "r5e.capture-profile/v2",
        "schemas": schemas,
        "authority": {
            "bindings": [{
                "streamPrefix": "urn:r5e:stream:",
                "actorPrefixes": ["urn:r5e:"],
                "issuerKeys": issuers,
                "sealerKeys": sealers,
            }],
            "checkpointKeys": issuers,
        },
        "durability": {
            "failureDomain": "local",
            "requiredPayloads": "submitted",
            "onFailure": "refuse",
        },
        "policyRequiredKinds": [],
        "deploymentPolicyRef": bytes_ref_for(b"policy", HashAlg::Sha384),
    });
    make_blob_384(&prof)
}

fn find<'a>(findings: &'a [Finding], subject: &str, check: &str) -> Option<&'a Finding> {
    findings
        .iter()
        .find(|f| f.subject == subject && f.check == check)
}

#[test]
fn a12_missing_and_unsupported_suite_revision_fail_closed() {
    let defs = make_hash_neutral_defs();
    let boot = MlKey::from_seed(1);
    let pub_key = MlKey::from_seed(2);
    let (prof_ref, prof_blob) = make_profile(&defs, &[&boot.keyid, &pub_key.keyid], &[]);

    let def_list: Vec<Value> = defs
        .iter()
        .map(|(k, (r, _))| json!({"kind": k, "definition": r}))
        .collect();
    let dp_payload = json!({
        "apiVersion": "provenance.r5e.io/v2",
        "kind": "DefinitionPublished",
        "schemaRef": defs["provenance.r5e.io/v2/DefinitionPublished"].0,
        "profileRef": prof_ref,
        "issuer": pub_key.keyid,
        "actor": "urn:r5e:actor:pub",
        "stream": "urn:r5e:stream:pub",
        "seq": 1,
        "previous": null,
        "capturedAt": "2026-12-03T00:00:00Z",
        "body": { "definitions": def_list },
    });
    let (dp_ref, dp_rec) = make_record_384(&dp_payload, &[SignerKey::Ml(&pub_key)]);

    // 1. Missing `suite` -> Layer 1 `suite`: failed / missing_suite_revision / about: null
    let cs_missing_payload = json!({
        "apiVersion": "provenance.r5e.io/v2",
        "kind": "ChainStarted",
        "schemaRef": defs["provenance.r5e.io/v2/ChainStarted"].0,
        "profileRef": prof_ref,
        "issuer": boot.keyid,
        "actor": "urn:r5e:actor:node",
        "stream": "urn:r5e:stream:demo:start",
        "seq": 1,
        "previous": null,
        "capturedAt": "2026-12-03T00:00:01Z",
        "body": {
            "deployment": "demo",
            "bootstrap": boot.keyid,
            "bootstrapKey": boot.key_bytes_obj(),
            "publication": dp_ref,
            "publisher": pub_key.keyid,
            "definitions": def_list,
        }
    });
    let (cs_missing_ref, cs_missing_rec) =
        make_record_384(&cs_missing_payload, &[SignerKey::Ml(&boot)]);

    let mut blobs: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs.push(prof_blob.clone());
    let bundle_missing = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [dp_rec.clone(), cs_missing_rec],
        "blobs": blobs,
        "keys": [boot.key_json(), pub_key.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });

    let rep = verify_bundle_value(&bundle_missing, &VerifyOptions::default());
    let sf = find(&rep.findings, &cs_missing_ref, "suite").expect("suite finding");
    assert_eq!(sf.layer, 1);
    assert_eq!(sf.result, "failed");
    assert_eq!(sf.code, "missing_suite_revision");
    assert_eq!(sf.about, None);
    let stf = find(&rep.findings, &cs_missing_ref, "start").expect("start finding");
    assert_eq!(stf.result, "failed");
    assert_eq!(stf.code, "invalid_start_record");

    // 2. Unsupported `suite` -> Layer 1 `suite`: failed / unsupported_suite_revision / about: Some(suite)
    let mut cs_bad_payload = cs_missing_payload;
    cs_bad_payload["body"]["suite"] = json!("r5e.suite/unknown-v99");
    let (cs_bad_ref, cs_bad_rec) = make_record_384(&cs_bad_payload, &[SignerKey::Ml(&boot)]);
    let mut bundle_bad = bundle_missing;
    bundle_bad["records"] = json!([dp_rec, cs_bad_rec]);
    let rep_bad = verify_bundle_value(&bundle_bad, &VerifyOptions::default());
    let sf_bad = find(&rep_bad.findings, &cs_bad_ref, "suite").expect("suite finding");
    assert_eq!(sf_bad.layer, 1);
    assert_eq!(sf_bad.result, "failed");
    assert_eq!(sf_bad.code, "unsupported_suite_revision");
    assert_eq!(sf_bad.about.as_deref(), Some("r5e.suite/unknown-v99"));
}

#[test]
fn a12_hybrid_genesis_r1_uniform_quorum_stray_cosigner_and_pq_invariant() {
    let defs = make_hash_neutral_defs();
    let boot = MlKey::from_seed(10);
    let pub_key = MlKey::from_seed(11);
    let r_pqc = MlKey::from_seed(12);
    let r_hw = Es384Key::from_seed(13);
    let r_hw2 = Es384Key::from_seed(14);
    let stray = MlKey::from_seed(15);
    let gw = MlKey::from_seed(16);
    let rec_key = MlKey::from_seed(17);

    let (prof_ref, prof_blob) = make_profile(
        &defs,
        &[
            &boot.keyid,
            &pub_key.keyid,
            &r_pqc.keyid,
            &r_hw.keyid,
            &gw.keyid,
            &stray.keyid,
        ],
        &[],
    );
    let def_list: Vec<Value> = defs
        .iter()
        .map(|(k, (r, _))| json!({"kind": k, "definition": r}))
        .collect();
    let (dp_ref, dp_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "DefinitionPublished",
            "schemaRef": defs["provenance.r5e.io/v2/DefinitionPublished"].0,
            "profileRef": prof_ref,
            "issuer": pub_key.keyid,
            "actor": "urn:r5e:actor:pub",
            "stream": "urn:r5e:stream:pub",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:00Z",
            "body": { "definitions": def_list },
        }),
        &[SignerKey::Ml(&pub_key)],
    );
    let (cs_ref, cs_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "ChainStarted",
            "schemaRef": defs["provenance.r5e.io/v2/ChainStarted"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:01Z",
            "body": {
                "suite": SUITE_CNSA2_V1,
                "deployment": "demo",
                "bootstrap": boot.keyid,
                "bootstrapKey": boot.key_bytes_obj(),
                "publication": dp_ref,
                "publisher": pub_key.keyid,
                "definitions": def_list,
            }
        }),
        &[SignerKey::Ml(&boot)],
    );
    let (dep_ref, dep_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Deployment",
            "schemaRef": defs["provenance.r5e.io/v2/Deployment"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 2,
            "previous": cs_ref,
            "capturedAt": "2026-12-03T00:00:02Z",
            "body": {
                "accepts": cs_ref,
                "bootstrap": boot.keyid,
                "claimedBy": r_pqc.keyid,
                "threshold": 2,
                "roots": [
                    {"key": r_pqc.keyid, "publicKey": r_pqc.key_bytes_obj(), "holder": "kms"},
                    {"key": r_hw.keyid, "publicKey": r_hw.key_bytes_obj(), "holder": "hardware"},
                ],
                "recoveryKeys": [rec_key.keyid],
            }
        }),
        &[SignerKey::Ml(&boot), SignerKey::Ml(&r_pqc)],
    );

    // 1. Valid quorum L0 (`[r_pqc, r_hw]`) + under-threshold solo L0 (`[r_pqc]`) + stray co-signer L0 (`[r_pqc, r_hw, stray]`)
    let (l0_ok_ref, l0_ok_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:01:00Z",
            "body": {
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r_pqc), SignerKey::Es384(&r_hw)],
    );
    let (l0_solo_ref, l0_solo_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 2,
            "previous": l0_ok_ref,
            "capturedAt": "2026-12-03T00:01:05Z",
            "body": {
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r_pqc)],
    );
    let (l0_stray_ref, l0_stray_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 3,
            "previous": l0_solo_ref,
            "capturedAt": "2026-12-03T00:01:10Z",
            "body": {
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[
            SignerKey::Ml(&r_pqc),
            SignerKey::Es384(&r_hw),
            SignerKey::Ml(&stray),
        ],
    );

    // 2. Direct root revocations: solo root rejected (`quorum_not_met`), stray rejected (`no_standing`), quorum ok
    let (rev_solo_ref, rev_solo_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Revocation",
            "schemaRef": defs["provenance.r5e.io/v2/Revocation"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 4,
            "previous": l0_stray_ref,
            "capturedAt": "2026-12-03T00:02:00Z",
            "body": { "target": l0_ok_ref, "reason": "solo test" }
        }),
        &[SignerKey::Ml(&r_pqc)],
    );
    let (rev_stray_ref, rev_stray_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Revocation",
            "schemaRef": defs["provenance.r5e.io/v2/Revocation"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 5,
            "previous": rev_solo_ref,
            "capturedAt": "2026-12-03T00:02:05Z",
            "body": { "target": l0_ok_ref, "reason": "stray test" }
        }),
        &[
            SignerKey::Ml(&r_pqc),
            SignerKey::Es384(&r_hw),
            SignerKey::Ml(&stray),
        ],
    );
    let (obs_ref, obs_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Observation",
            "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
            "profileRef": prof_ref,
            "issuer": gw.keyid,
            "actor": "urn:r5e:actor:gw",
            "stream": "urn:r5e:stream:demo:work",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:03:00Z",
            "body": { "topic": "note", "contentRefs": [] }
        }),
        &[SignerKey::Ml(&gw)],
    );

    let mut blobs: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs.push(prof_blob.clone());
    let bundle = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [dp_rec.clone(), cs_rec.clone(), dep_rec.clone(), l0_ok_rec, l0_solo_rec, l0_stray_rec, rev_solo_rec, rev_stray_rec, obs_rec],
        "blobs": blobs.clone(),
        "keys": [boot.key_json(), pub_key.key_json(), r_pqc.key_json(), r_hw.key_json(), stray.key_json(), gw.key_json(), rec_key.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });

    let mut opts = VerifyOptions::default();
    opts.trusted_chain = Some(dep_ref.clone());
    opts.add_trusted_publisher(format!("{}=r5e.io", pub_key.keyid))
        .unwrap();

    let rep = verify_bundle_value(&bundle, &opts);
    assert_eq!(find(&rep.findings, &cs_ref, "suite").unwrap().code, "ok");
    assert_eq!(find(&rep.findings, &dep_ref, "start").unwrap().code, "ok");
    assert_eq!(
        find(&rep.findings, &l0_ok_ref, "authority").unwrap().code,
        "ok"
    );
    assert_eq!(
        find(&rep.findings, &l0_solo_ref, "authority").unwrap().code,
        "quorum_not_met"
    );
    let stray_f = find(&rep.findings, &l0_stray_ref, "authority").unwrap();
    assert_eq!(stray_f.code, "no_standing");
    assert_eq!(stray_f.about.as_deref(), Some(stray.keyid.as_str()));
    assert_eq!(
        find(&rep.findings, &rev_solo_ref, "authority")
            .unwrap()
            .code,
        "quorum_not_met"
    );
    let rev_stray_f = find(&rep.findings, &rev_stray_ref, "authority").unwrap();
    assert_eq!(rev_stray_f.code, "no_standing");
    assert_eq!(rev_stray_f.about.as_deref(), Some(stray.keyid.as_str()));
    // Solo and stray revocations were NOT active, so `obs_ref` remains `ok`!
    assert_eq!(
        find(&rep.findings, &obs_ref, "authority").unwrap().code,
        "ok"
    );

    // 3. Recovery `RootsChanged` violating PQ invariant (`2 es384 roots` with `threshold: 2`) -> `insufficient_pq_root_quorum`
    let (rc_bad_ref, rc_bad_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "RootsChanged",
            "schemaRef": defs["provenance.r5e.io/v2/RootsChanged"].0,
            "profileRef": prof_ref,
            "issuer": rec_key.keyid,
            "actor": "urn:r5e:actor:recovery",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 3,
            "previous": dep_ref,
            "capturedAt": "2026-12-03T00:05:00Z",
            "body": {
                "chain": dep_ref,
                "replaces": dep_ref,
                "authorization": "recovery",
                "signer": rec_key.keyid,
                "signerKey": rec_key.key_bytes_obj(),
                "threshold": 2,
                "roots": [
                    {"key": r_hw.keyid, "publicKey": r_hw.key_bytes_obj(), "holder": "hardware"},
                    {"key": r_hw2.keyid, "publicKey": r_hw2.key_bytes_obj(), "holder": "hardware"},
                ]
            }
        }),
        &[SignerKey::Ml(&rec_key)],
    );
    let bundle_bad_pq = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [dp_rec, cs_rec, dep_rec, rc_bad_rec],
        "blobs": blobs,
        "keys": [boot.key_json(), pub_key.key_json(), r_pqc.key_json(), r_hw.key_json(), r_hw2.key_json(), rec_key.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep_bad_pq = verify_bundle_value(&bundle_bad_pq, &opts);
    let rc_start = find(&rep_bad_pq.findings, &rc_bad_ref, "start").unwrap();
    assert_eq!(rc_start.result, "failed");
    assert_eq!(rc_start.code, "insufficient_pq_root_quorum");
    assert_eq!(rc_start.about, None);
}

#[test]
fn a12_threshold_change_same_roots_revision_supersession_and_operator_siloed_sealer() {
    let defs = make_hash_neutral_defs();
    let boot = MlKey::from_seed(20);
    let pub_key = MlKey::from_seed(21);
    let r1 = MlKey::from_seed(22);
    let r2 = MlKey::from_seed(23);
    let rec_key = MlKey::from_seed(24);
    let op = MlKey::from_seed(25);
    let gw = MlKey::from_seed(26);
    let other_gw = MlKey::from_seed(28);
    let sealer = MlKey::from_seed(27);

    let (prof_ref, prof_blob) = make_profile(
        &defs,
        &[
            &boot.keyid,
            &pub_key.keyid,
            &r1.keyid,
            &r2.keyid,
            &rec_key.keyid,
            &op.keyid,
            &gw.keyid,
            &sealer.keyid,
        ],
        &[&sealer.keyid],
    );
    let def_list: Vec<Value> = defs
        .iter()
        .map(|(k, (r, _))| json!({"kind": k, "definition": r}))
        .collect();
    let (dp_ref, dp_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "DefinitionPublished",
            "schemaRef": defs["provenance.r5e.io/v2/DefinitionPublished"].0,
            "profileRef": prof_ref,
            "issuer": pub_key.keyid,
            "actor": "urn:r5e:actor:pub",
            "stream": "urn:r5e:stream:pub",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:00Z",
            "body": { "definitions": def_list },
        }),
        &[SignerKey::Ml(&pub_key)],
    );
    let (cs_ref, cs_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "ChainStarted",
            "schemaRef": defs["provenance.r5e.io/v2/ChainStarted"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:01Z",
            "body": {
                "suite": SUITE_CNSA2_V1,
                "deployment": "demo",
                "bootstrap": boot.keyid,
                "bootstrapKey": boot.key_bytes_obj(),
                "publication": dp_ref,
                "publisher": pub_key.keyid,
                "definitions": def_list,
            }
        }),
        &[SignerKey::Ml(&boot)],
    );
    // S_2: roots = {r1, r2}, threshold = 1
    let (dep_ref, dep_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Deployment",
            "schemaRef": defs["provenance.r5e.io/v2/Deployment"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 2,
            "previous": cs_ref,
            "capturedAt": "2026-12-03T00:00:02Z",
            "body": {
                "accepts": cs_ref,
                "bootstrap": boot.keyid,
                "claimedBy": r1.keyid,
                "threshold": 1,
                "roots": [
                    {"key": r1.keyid, "publicKey": r1.key_bytes_obj(), "holder": "kms"},
                    {"key": r2.keyid, "publicKey": r2.key_bytes_obj(), "holder": "kms"},
                ],
                "recoveryKeys": [rec_key.keyid],
            }
        }),
        &[SignerKey::Ml(&boot), SignerKey::Ml(&r1)],
    );
    // S_3: SAME roots {r1, r2}, threshold raised 1 -> 2 at 00:10:00Z!
    let (rc_ref, rc_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "RootsChanged",
            "schemaRef": defs["provenance.r5e.io/v2/RootsChanged"].0,
            "profileRef": prof_ref,
            "issuer": rec_key.keyid,
            "actor": "urn:r5e:actor:rec",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 3,
            "previous": dep_ref,
            "capturedAt": "2026-12-03T00:10:00Z",
            "body": {
                "chain": dep_ref,
                "replaces": dep_ref,
                "authorization": "recovery",
                "signer": rec_key.keyid,
                "signerKey": rec_key.key_bytes_obj(),
                "threshold": 2,
                "roots": [
                    {"key": r1.keyid, "publicKey": r1.key_bytes_obj(), "holder": "kms"},
                    {"key": r2.keyid, "publicKey": r2.key_bytes_obj(), "holder": "kms"},
                ],
            }
        }),
        &[SignerKey::Ml(&rec_key)],
    );

    // Sealer endorsed under head revision S_3 (`[r1, r2]` at 00:10:01Z) so it has unconditional standing!
    let (_l0_sealer_ref, l0_sealer_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth-s",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:10:01Z",
            "body": {
                "subject": sealer.keyid,
                "kinds": ["provenance.r5e.io/v2/EpochSeal"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r1), SignerKey::Ml(&r2)],
    );

    // Three L0s signed by solo `r1`:
    // (1) pre-change & sealed < 00:10:00Z -> `ok`
    // (2) pre-change & UNSEALED -> `incomplete / time_rests_on_the_signer / about: rc_ref`
    // (3) post-change (00:11:00Z) & UNSEALED -> `failed / ended / about: rc_ref`
    let (l0_sealed_ref, l0_sealed_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth-pre",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:05:00Z",
            "body": {
                "subject": op.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": true,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r1)],
    );
    let (l0_unsealed_pre_ref, l0_unsealed_pre_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth-unsealed",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:06:00Z",
            "body": {
                "subject": other_gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r1)],
    );
    let (l0_post_ref, l0_post_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth-unsealed",
            "seq": 2,
            "previous": l0_unsealed_pre_ref,
            "capturedAt": "2026-12-03T00:11:00Z",
            "body": {
                "subject": other_gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r1)],
    );

    // Seal `l0_sealed_ref` at 00:08:00Z (< 00:10:00Z)!
    let (seal1_ref, seal1_rec, man1_blob) = make_seal_and_manifest(
        &sealer,
        "urn:r5e:stream:demo:auth-pre",
        1,
        1,
        &[&l0_sealed_ref],
        1,
        None,
        None,
        "2026-12-03T00:08:00Z",
        &prof_ref,
        &defs["provenance.r5e.io/v2/EpochSeal"].0,
    );

    // Operator `op` delegates to `gw` (`op -> gw`), `gw` writes 2 observations:
    // obs_before_rev at 00:15:00Z sealed at 00:16:00Z, obs_after_rev at 00:25:00Z sealed at 00:26:00Z.
    // Operator revokes `op -> gw` at 00:20:00Z (so `e > s1` for obs1 -> ok, `e < s2` for obs2 -> ended, while Sealer stays qualifying!).
    let (l1_gw_ref, l1_gw_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": op.keyid,
            "actor": "urn:r5e:actor:op",
            "stream": "urn:r5e:stream:demo:op",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:12:00Z",
            "body": {
                "parent": l0_sealed_ref,
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&op)],
    );
    let (obs1_ref, obs1_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Observation",
            "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
            "profileRef": prof_ref,
            "issuer": gw.keyid,
            "actor": "urn:r5e:actor:gw",
            "stream": "urn:r5e:stream:demo:work",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:15:00Z",
            "body": { "topic": "before_rev", "contentRefs": [] }
        }),
        &[SignerKey::Ml(&gw)],
    );
    let (obs2_ref, obs2_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Observation",
            "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
            "profileRef": prof_ref,
            "issuer": gw.keyid,
            "actor": "urn:r5e:actor:gw",
            "stream": "urn:r5e:stream:demo:work",
            "seq": 2,
            "previous": obs1_ref,
            "capturedAt": "2026-12-03T00:25:00Z",
            "body": { "topic": "after_rev", "contentRefs": [] }
        }),
        &[SignerKey::Ml(&gw)],
    );
    let (op_rev_ref, op_rev_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Revocation",
            "schemaRef": defs["provenance.r5e.io/v2/Revocation"].0,
            "profileRef": prof_ref,
            "issuer": op.keyid,
            "actor": "urn:r5e:actor:op",
            "stream": "urn:r5e:stream:demo:op",
            "seq": 2,
            "previous": l1_gw_ref,
            "capturedAt": "2026-12-03T00:20:00Z",
            "body": { "target": l1_gw_ref, "reason": "fast shutoff" }
        }),
        &[SignerKey::Ml(&op)],
    );
    let (seal2_ref, seal2_rec, man2_blob) = make_seal_and_manifest(
        &sealer,
        "urn:r5e:stream:demo:work",
        1,
        1,
        &[&obs1_ref],
        2,
        Some(&seal1_ref),
        None,
        "2026-12-03T00:16:00Z",
        &prof_ref,
        &defs["provenance.r5e.io/v2/EpochSeal"].0,
    );
    let (seal3_ref, seal3_rec, man3_blob) = make_seal_and_manifest(
        &sealer,
        "urn:r5e:stream:demo:work",
        2,
        2,
        &[&obs2_ref],
        3,
        Some(&seal2_ref),
        Some(&seal2_ref),
        "2026-12-03T00:26:00Z",
        &prof_ref,
        &defs["provenance.r5e.io/v2/EpochSeal"].0,
    );

    // Cross-suite citation on `Checkpoint` -> Layer 3 `cross_suite_citation` `incomplete`
    let foreign_chain =
        "evidence:sha256:7c45caf3de9a3014b662d67c44705b6fdb180c06492abbb9e4a216828ef686c5";
    let foreign_root = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let (cp_ref, cp_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Checkpoint",
            "schemaRef": defs["provenance.r5e.io/v2/Checkpoint"].0,
            "profileRef": prof_ref,
            "issuer": sealer.keyid,
            "actor": "urn:r5e:actor:sealer",
            "stream": "urn:r5e:stream:demo:checkpoints",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:30:00Z",
            "body": {
                "seals": [seal3_ref],
                "crossSuiteCitations": [{
                    "suite": "r5e.suite/v2-sha256",
                    "chain": foreign_chain,
                    "stream": "urn:r5e:stream:legacy:work",
                    "treeSize": 42,
                    "root": foreign_root,
                }]
            }
        }),
        &[SignerKey::Ml(&sealer)],
    );

    let mut blobs: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs.extend([prof_blob, man1_blob, man2_blob, man3_blob]);
    let bundle = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [
            dp_rec, cs_rec, dep_rec, rc_rec,
            l0_sealer_rec, l0_sealed_rec, l0_unsealed_pre_rec, l0_post_rec,
            l1_gw_rec, obs1_rec, obs2_rec, op_rev_rec,
            seal1_rec, seal2_rec, seal3_rec, cp_rec
        ],
        "blobs": blobs,
        "keys": [boot.key_json(), pub_key.key_json(), r1.key_json(), r2.key_json(), rec_key.key_json(), op.key_json(), gw.key_json(), sealer.key_json()],
        "seals": [seal1_ref, seal2_ref, seal3_ref],
        "checkpoints": [cp_ref],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });

    let mut opts = VerifyOptions::default();
    opts.trusted_chain = Some(dep_ref);
    opts.add_trusted_publisher(format!("{}=r5e.io", pub_key.keyid))
        .unwrap();

    let rep = verify_bundle_value(&bundle, &opts);

    // Threshold-change revision supersession checks:
    assert_eq!(
        find(&rep.findings, &l0_sealed_ref, "authority")
            .unwrap()
            .code,
        "ok"
    );
    let pre_f = find(&rep.findings, &l0_unsealed_pre_ref, "authority").unwrap();
    assert_eq!(pre_f.result, "incomplete");
    assert_eq!(pre_f.code, "time_rests_on_the_signer");
    assert_eq!(pre_f.about.as_deref(), Some(rc_ref.as_str()));
    let post_f = find(&rep.findings, &l0_post_ref, "authority").unwrap();
    assert_eq!(post_f.result, "failed");
    assert_eq!(post_f.code, "ended");
    assert_eq!(post_f.about.as_deref(), Some(rc_ref.as_str()));

    // Operator revokes gateway while sealer under root stays qualifying:
    assert_eq!(
        find(&rep.findings, &op_rev_ref, "authority").unwrap().code,
        "ok"
    );
    assert_eq!(
        find(&rep.findings, &obs1_ref, "authority").unwrap().code,
        "ok"
    ); // e > s2
    let obs2_f = find(&rep.findings, &obs2_ref, "authority").unwrap();
    assert_eq!(obs2_f.result, "failed");
    assert_eq!(obs2_f.code, "ended"); // e < s3
    assert_eq!(obs2_f.about.as_deref(), Some(op_rev_ref.as_str()));
    assert_eq!(
        find(&rep.findings, &seal3_ref, "authority").unwrap().code,
        "ok"
    );
    assert_eq!(find(&rep.findings, &seal3_ref, "epoch").unwrap().code, "ok");

    // Cross-suite citation explicitly reported `incomplete`:
    let cs_cit = find(&rep.findings, &cp_ref, "cross_suite_citation").unwrap();
    assert_eq!(cs_cit.layer, 3);
    assert_eq!(cs_cit.result, "incomplete");
    assert_eq!(cs_cit.code, "cross_suite_membership_unchecked");
    assert_eq!(
        cs_cit.about.as_deref(),
        Some(format!("chain:{foreign_chain}/{foreign_root}").as_str())
    );
}

#[test]
fn a12_external_mu_role_restrictions_and_wasm_ffi_roundtrip() {
    let defs = make_hash_neutral_defs();
    let ml = MlKey::from_seed(30);
    let es384 = Es384Key::from_seed(31);
    let (prof_ref, prof_blob) = make_profile(&defs, &[&ml.keyid, &es384.keyid], &[]);

    // 1. Positive external-mu ML-DSA-87 record verified through WASM FFI
    let payload = json!({
        "apiVersion": "provenance.r5e.io/v2",
        "kind": "Observation",
        "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
        "profileRef": prof_ref,
        "issuer": ml.keyid,
        "actor": "urn:r5e:actor:gw",
        "stream": "urn:r5e:stream:demo:work",
        "seq": 1,
        "previous": null,
        "capturedAt": "2026-12-03T00:00:00Z",
        "body": { "topic": "external_mu", "contentRefs": [] }
    });
    let payload_bytes = encode_canonical_json(&payload).unwrap().into_bytes();
    let rec_ref = evidence_ref_for(&payload_bytes, HashAlg::Sha384);
    let ext_sig = ml.sign_payload_external_mu(&payload_bytes);

    let mut blobs: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs.push(prof_blob.clone());
    let bundle = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [{
            "ref": rec_ref,
            "envelope": {
                "payloadType": DSSE_PAYLOAD_TYPE_V2,
                "payload": STANDARD.encode(&payload_bytes),
                "signatures": [ext_sig],
            }
        }],
        "blobs": blobs.clone(),
        "keys": [ml.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let ffi_raw = verify_v2_ffi_bytes(
        &bundle_bytes,
        serde_json::to_vec(&json!({"trustedProfiles": [prof_ref]}))
            .unwrap()
            .as_slice(),
    );
    let ffi_val: Value = serde_json::from_slice(&ffi_raw).unwrap();
    assert_eq!(ffi_val["ok"], true);
    assert_eq!(ffi_val["sound"], true);
    let findings = ffi_val["report"]["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["check"] == "signature" && f["result"] == "ok")
    );
    assert!(
        findings
            .iter()
            .any(|f| f["check"] == "body" && f["result"] == "ok")
    );

    // 2. Non-root `es384` signing an `Observation` -> Layer 1 `signature`: `algorithm_not_allowed_for_role`
    let (bad_obs_ref, bad_obs_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Observation",
            "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
            "profileRef": prof_ref,
            "issuer": es384.keyid,
            "actor": "urn:r5e:actor:gw",
            "stream": "urn:r5e:stream:demo:work",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:00Z",
            "body": { "topic": "wrong_alg", "contentRefs": [] }
        }),
        &[SignerKey::Es384(&es384)],
    );
    let bad_bundle = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [bad_obs_rec],
        "blobs": blobs,
        "keys": [es384.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep_bad = verify_bundle_bytes(
        &serde_json::to_vec(&bad_bundle).unwrap(),
        &VerifyOptions::default(),
    )
    .unwrap();
    let sig_f = find(&rep_bad.findings, &bad_obs_ref, "signature").unwrap();
    assert_eq!(sig_f.result, "failed");
    assert_eq!(sig_f.code, "algorithm_not_allowed_for_role");
}

#[test]
fn a12_claimed_by_es384_threshold_cap_dropped_algs_and_trusted_roots_without_start() {
    let defs = make_hash_neutral_defs();
    let boot = MlKey::from_seed(40);
    let pub_key = MlKey::from_seed(41);
    let r_pqc = MlKey::from_seed(42);
    let r_hw = Es384Key::from_seed(43);
    let gw = MlKey::from_seed(44);
    let (prof_ref, prof_blob) = make_profile(
        &defs,
        &[
            &boot.keyid,
            &pub_key.keyid,
            &r_pqc.keyid,
            &r_hw.keyid,
            &gw.keyid,
        ],
        &[],
    );
    let def_list: Vec<Value> = defs
        .iter()
        .map(|(k, (r, _))| json!({"kind": k, "definition": r}))
        .collect();
    let (dp_ref, dp_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "DefinitionPublished",
            "schemaRef": defs["provenance.r5e.io/v2/DefinitionPublished"].0,
            "profileRef": prof_ref,
            "issuer": pub_key.keyid,
            "actor": "urn:r5e:actor:pub",
            "stream": "urn:r5e:stream:pub",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:00Z",
            "body": { "definitions": def_list },
        }),
        &[SignerKey::Ml(&pub_key)],
    );
    let (cs_ref, cs_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "ChainStarted",
            "schemaRef": defs["provenance.r5e.io/v2/ChainStarted"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:00:01Z",
            "body": {
                "suite": SUITE_CNSA2_V1,
                "deployment": "demo",
                "bootstrap": boot.keyid,
                "bootstrapKey": boot.key_bytes_obj(),
                "publication": dp_ref,
                "publisher": pub_key.keyid,
                "definitions": def_list,
            }
        }),
        &[SignerKey::Ml(&boot)],
    );

    // 1. `Deployment.body.claimedBy` signed by `es384` root -> rejected at signature, body, and start!
    let (dep_es384_ref, dep_es384_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Deployment",
            "schemaRef": defs["provenance.r5e.io/v2/Deployment"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 2,
            "previous": cs_ref,
            "capturedAt": "2026-12-03T00:00:02Z",
            "body": {
                "accepts": cs_ref,
                "bootstrap": boot.keyid,
                "claimedBy": r_hw.keyid,
                "threshold": 2,
                "roots": [
                    {"key": r_pqc.keyid, "publicKey": r_pqc.key_bytes_obj(), "holder": "kms"},
                    {"key": r_hw.keyid, "publicKey": r_hw.key_bytes_obj(), "holder": "hardware"},
                ],
            }
        }),
        &[SignerKey::Ml(&boot), SignerKey::Es384(&r_hw)],
    );
    let mut blobs: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs.push(prof_blob.clone());
    let b1 = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [dp_rec.clone(), cs_rec.clone(), dep_es384_rec],
        "blobs": blobs.clone(),
        "keys": [boot.key_json(), pub_key.key_json(), r_pqc.key_json(), r_hw.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep1 = verify_bundle_value(&b1, &VerifyOptions::default());
    assert!(rep1.findings.iter().any(|f| {
        f.subject == dep_es384_ref
            && f.check == "signature"
            && f.code == "algorithm_not_allowed_for_role"
            && f.about.as_deref() == Some(r_hw.keyid.as_str())
    }));
    assert_eq!(
        find(&rep1.findings, &dep_es384_ref, "body").unwrap().code,
        "algorithm_not_allowed_for_role"
    );
    assert_eq!(
        find(&rep1.findings, &dep_es384_ref, "start").unwrap().code,
        "invalid_start_record"
    );

    // 2. `threshold > 16` at `Deployment` -> `body_does_not_match_definition` + `invalid_start_record`
    let (dep_t17_ref, dep_t17_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Deployment",
            "schemaRef": defs["provenance.r5e.io/v2/Deployment"].0,
            "profileRef": prof_ref,
            "issuer": boot.keyid,
            "actor": "urn:r5e:actor:node",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 2,
            "previous": cs_ref,
            "capturedAt": "2026-12-03T00:00:02Z",
            "body": {
                "accepts": cs_ref,
                "bootstrap": boot.keyid,
                "claimedBy": r_pqc.keyid,
                "threshold": 17,
                "roots": [
                    {"key": r_pqc.keyid, "publicKey": r_pqc.key_bytes_obj(), "holder": "kms"},
                ],
            }
        }),
        &[SignerKey::Ml(&boot), SignerKey::Ml(&r_pqc)],
    );
    let b2 = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [dp_rec, cs_rec, dep_t17_rec],
        "blobs": blobs.clone(),
        "keys": [boot.key_json(), pub_key.key_json(), r_pqc.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep2 = verify_bundle_value(&b2, &VerifyOptions::default());
    assert_eq!(
        find(&rep2.findings, &dep_t17_ref, "body").unwrap().code,
        "body_does_not_match_definition"
    );
    assert_eq!(
        find(&rep2.findings, &dep_t17_ref, "start").unwrap().code,
        "invalid_start_record"
    );

    // 3. Dropped `ed25519` key with `sha384` keyid cleanly isolates Layer 1 `unsupported_algorithm`
    //    without cascading `envelope_does_not_match_schema` or `unreadable_profile`.
    let ed_kid = format!("key:ed25519:sha384:{}", "11".repeat(48));
    let (ed_prof_ref, ed_prof_blob) = make_profile(&defs, &[&ed_kid], &[]);
    let ed_payload = json!({
        "apiVersion": "provenance.r5e.io/v2",
        "kind": "Observation",
        "schemaRef": defs["provenance.r5e.io/v2/Observation"].0,
        "profileRef": ed_prof_ref,
        "issuer": ed_kid,
        "actor": "urn:r5e:actor:gw",
        "stream": "urn:r5e:stream:demo:work",
        "seq": 1,
        "previous": null,
        "capturedAt": "2026-12-03T00:00:00Z",
        "body": { "topic": "dropped_alg", "contentRefs": [] }
    });
    let ed_bytes = encode_canonical_json(&ed_payload).unwrap().into_bytes();
    let ed_ref = evidence_ref_for(&ed_bytes, HashAlg::Sha384);
    let mut blobs3: Vec<Value> = defs.values().map(|(_, b)| b.clone()).collect();
    blobs3.push(ed_prof_blob);
    let b3 = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [{
            "ref": ed_ref,
            "envelope": {
                "payloadType": DSSE_PAYLOAD_TYPE_V2,
                "payload": STANDARD.encode(&ed_bytes),
                "signatures": [{"keyid": ed_kid, "sig": STANDARD.encode([0u8; 64])}],
            }
        }],
        "blobs": blobs3,
        "keys": [{"keyid": ed_kid, "algorithm": "ed25519", "bytes": STANDARD.encode([7u8; 32])}],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep3 = verify_bundle_value(&b3, &VerifyOptions::default());
    assert_eq!(
        find(&rep3.findings, &ed_ref, "signature").unwrap().code,
        "unsupported_algorithm"
    );
    assert_eq!(find(&rep3.findings, &ed_ref, "body").unwrap().code, "ok");
    assert_eq!(
        find(&rep3.findings, &ed_ref, "profile_bounds")
            .unwrap()
            .code,
        "ok"
    );

    // 4. `--trusted-root` without start stream:
    //    - pure `es384` root NEVER authorizes
    //    - hybrid `[es384, ml-dsa-87]` requires synthetic threshold 2 (`solo ml-dsa-87` -> `quorum_not_met`, both -> `ok`)
    let (l0_es_only_ref, l0_es_only_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r_hw.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T00:01:00Z",
            "body": {
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Es384(&r_hw)],
    );
    let (l0_both_ref, l0_both_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": defs["provenance.r5e.io/v2/Endorsement"].0,
            "profileRef": prof_ref,
            "issuer": r_pqc.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 2,
            "previous": l0_es_only_ref,
            "capturedAt": "2026-12-03T00:01:05Z",
            "body": {
                "subject": gw.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z",
            }
        }),
        &[SignerKey::Ml(&r_pqc), SignerKey::Es384(&r_hw)],
    );
    let b4 = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [l0_es_only_rec, l0_both_rec],
        "blobs": blobs,
        "keys": [r_pqc.key_json(), r_hw.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });

    let b4_bytes = serde_json::to_vec(&b4).unwrap();

    // Ruling 2: standalone `trusted_roots` without `trusted_chain` MUST be rejected at input
    // validation (`verify_bundle_bytes` Err / WASM FFI exitCode 2) under `cnsa2-v1`.
    let mut opts_es_only = VerifyOptions::default();
    opts_es_only.trusted_roots = Some([r_hw.keyid.clone()].into_iter().collect());
    assert!(verify_bundle_bytes(&b4_bytes, &opts_es_only).is_err());

    let mut opts_hybrid = VerifyOptions::default();
    opts_hybrid.trusted_roots = Some(
        [r_hw.keyid.clone(), r_pqc.keyid.clone()]
            .into_iter()
            .collect(),
    );
    assert!(verify_bundle_bytes(&b4_bytes, &opts_hybrid).is_err());

    let ffi_standalone: Value = serde_json::from_slice(&verify_v2_ffi_bytes(
        &b4_bytes,
        &serde_json::to_vec(&json!({"trustedRoots": [r_pqc.keyid]})).unwrap(),
    ))
    .unwrap();
    assert_eq!(ffi_standalone["ok"], json!(false));
    assert_eq!(ffi_standalone["exitCode"], json!(2));

    // Direct `verify_bundle_value` defense-in-depth still rejects pure-es384 root standing and
    // enforces synthetic PQ-dominant threshold on hybrid roots.
    let rep_es_only = verify_bundle_value(&b4, &opts_es_only);
    assert_eq!(
        find(&rep_es_only.findings, &l0_es_only_ref, "authority")
            .unwrap()
            .code,
        "no_standing"
    );
    let rep_hybrid = verify_bundle_value(&b4, &opts_hybrid);
    assert_eq!(
        find(&rep_hybrid.findings, &l0_es_only_ref, "authority")
            .unwrap()
            .code,
        "quorum_not_met"
    );
    assert_eq!(
        find(&rep_hybrid.findings, &l0_both_ref, "authority")
            .unwrap()
            .code,
        "ok"
    );
}

#[test]
fn a12_foreign_hash_exception_strictly_scoped_to_checkpoint_cross_suite_citations() {
    use r5e_verify_rs::provenance_v2::{Suite, definition::ParsedDefinition};

    let sha256_ev = format!("evidence:sha256:{}", "a".repeat(64));
    let sha256_digest = format!("sha256:{}", "b".repeat(64));
    let sha384_ev = format!("evidence:sha384:{}", "c".repeat(96));

    // 1. Custom extension kind with a top-level `crossSuiteCitations` property MUST reject
    //    foreign `sha256` refs under `cnsa2-v1` (exception belongs strictly to
    //    `provenance.r5e.io/v2/Checkpoint.body.crossSuiteCitations[*]`).
    let custom_def_val = json!({
        "format": "r5e.kind-definition/v1",
        "kind": "acme.example/v1/CitationLike",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["crossSuiteCitations"],
            "properties": {
                "crossSuiteCitations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["suite", "chain", "stream", "treeSize", "root"],
                        "properties": {
                            "suite": {"type": "string", "pattern": "^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9-]*$"},
                            "chain": {"type": "string", "pattern": "^evidence:[a-z0-9-]+:[0-9a-f]+$"},
                            "stream": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$"},
                            "treeSize": {"type": "integer", "minimum": 1},
                            "root": {"type": "string", "pattern": "^[a-z0-9-]+:[0-9a-f]+$"}
                        }
                    }
                }
            }
        }
    });
    let custom_def_bytes = encode_canonical_json(&custom_def_val).unwrap().into_bytes();
    let custom_def = ParsedDefinition::parse(&custom_def_bytes).expect("parse custom def");
    let foreign_body = json!({
        "crossSuiteCitations": [{
            "suite": "r5e.suite/v2-sha256",
            "chain": sha256_ev,
            "stream": "urn:r5e:stream:old:main",
            "treeSize": 1,
            "root": sha256_digest,
        }]
    });
    assert!(
        !custom_def.validate_body_for_suite(&foreign_body, &[], Suite::Cnsa2V1),
        "non-Checkpoint kind must not receive foreign-hash exception on crossSuiteCitations"
    );

    // 2. End-to-end bundle check: custom extension record with `crossSuiteCitations` carrying a
    //    legacy `sha256` ref MUST fail Layer 2 `body` (`body_does_not_match_definition`).
    let (custom_def_ref, custom_def_blob) = make_blob_384(&custom_def_val);
    let actor = MlKey::from_seed(91);
    let mut defs = make_hash_neutral_defs();
    defs.insert(
        "acme.example/v1/CitationLike".to_string(),
        (custom_def_ref.clone(), custom_def_blob.clone()),
    );
    let (prof_ref, prof_blob) = make_profile(&defs, &[&actor.keyid], &[]);
    let (rec_ref, rec) = make_record_384(
        &json!({
            "apiVersion": "acme.example/v1",
            "kind": "CitationLike",
            "schemaRef": custom_def_ref,
            "profileRef": prof_ref,
            "issuer": actor.keyid,
            "actor": "urn:r5e:actor:custom",
            "stream": "urn:r5e:stream:custom:1",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T01:00:00Z",
            "body": foreign_body,
        }),
        &[SignerKey::Ml(&actor)],
    );
    let bundle = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [rec],
        "blobs": [prof_blob, custom_def_blob],
        "keys": [actor.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let rep = verify_bundle_value(&bundle, &VerifyOptions::default());
    let bf = find(&rep.findings, &rec_ref, "body").unwrap();
    assert_eq!(bf.result, "failed");
    assert_eq!(bf.code, "body_does_not_match_definition");

    // 3. `provenance.r5e.io/v2/Checkpoint` allows foreign hash strictly on direct
    //    `body.crossSuiteCitations[*]` fields, NEVER on `body.seals`, `body.previous`,
    //    or any nested property named `crossSuiteCitations`.
    let cp_def_bytes =
        include_bytes!("../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Checkpoint.json");
    let cp_def = ParsedDefinition::parse(cp_def_bytes).expect("parse Checkpoint def");
    let cp_valid = json!({
        "seals": [sha384_ev],
        "crossSuiteCitations": [{
            "suite": "r5e.suite/v2-sha256",
            "chain": sha256_ev,
            "stream": "urn:r5e:stream:old:main",
            "treeSize": 4,
            "root": sha256_digest,
        }]
    });
    assert!(cp_def.validate_body_for_suite(&cp_valid, &[], Suite::Cnsa2V1));

    let cp_bad_seal = json!({
        "seals": [sha256_ev],
        "crossSuiteCitations": [{
            "suite": "r5e.suite/v2-sha256",
            "chain": sha256_ev,
            "stream": "urn:r5e:stream:old:main",
            "treeSize": 4,
            "root": sha256_digest,
        }]
    });
    assert!(!cp_def.validate_body_for_suite(&cp_bad_seal, &[], Suite::Cnsa2V1));

    // Nested `crossSuiteCitations` inside another property of a `Checkpoint`-shaped def MUST fail!
    let nested_cp_def_val = json!({
        "format": "r5e.kind-definition/v1",
        "kind": "provenance.r5e.io/v2/Checkpoint",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["wrapper"],
            "properties": {
                "wrapper": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["crossSuiteCitations"],
                    "properties": {
                        "crossSuiteCitations": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["chain"],
                                "properties": {
                                    "chain": {"type": "string", "pattern": "^evidence:[a-z0-9-]+:[0-9a-f]+$"}
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    let nested_cp_def = ParsedDefinition::parse(
        encode_canonical_json(&nested_cp_def_val)
            .unwrap()
            .as_bytes(),
    )
    .expect("parse nested Checkpoint def");
    let nested_foreign = json!({
        "wrapper": {
            "crossSuiteCitations": [{"chain": sha256_ev}]
        }
    });
    assert!(
        !nested_cp_def.validate_body_for_suite(&nested_foreign, &[], Suite::Cnsa2V1),
        "nested crossSuiteCitations inside Checkpoint must not receive foreign-hash exception"
    );
}

#[test]
fn a12_top_level_export_arrays_custom_patterns_and_malformed_custom_defs_never_panic() {
    use r5e_verify_rs::provenance_v2::{Suite, definition::ParsedDefinition};

    let sha256_ev = format!("evidence:sha256:{}", "a".repeat(64));
    let sha256_bytes = format!("bytes:sha256:{}", "b".repeat(64));
    let sha256_digest = format!("sha256:{}", "c".repeat(64));
    let sha256_kid = format!("key:ml-dsa-87:sha256:{}", "d".repeat(64));
    let sha384_ev = format!("evidence:sha384:{}", "e".repeat(96));
    let sha384_bytes = format!("bytes:sha384:{}", "f".repeat(96));

    // 1. Foreign `sha256` refs in ANY top-level export array MUST fail §3 with `malformed_bundle`:
    let bad_bundles = [
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [], "keys": [],
            "seals": [sha256_ev], "checkpoints": [], "proofs": [], "publicationProofs": [], "omissions": []
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [], "keys": [],
            "seals": [], "checkpoints": [sha256_ev], "proofs": [], "publicationProofs": [], "omissions": []
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [], "keys": [],
            "seals": [], "checkpoints": [], "proofs": [], "publicationProofs": [],
            "omissions": [{"ref": sha256_bytes, "reason": "withheld"}]
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [],
            "keys": [{"keyid": sha256_kid, "algorithm": "ml-dsa-87", "bytes": "AA=="}],
            "seals": [], "checkpoints": [], "proofs": [], "publicationProofs": [], "omissions": []
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [], "keys": [], "seals": [], "checkpoints": [], "proofs": [],
            "publicationProofs": [{"targetProfileRef": sha256_bytes, "commitment": sha384_ev, "proofRef": sha384_bytes}],
            "omissions": []
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": [{"stream": "urn:r5e:stream:s:1", "seq": 1, "event": sha256_ev}]},
            "records": [], "blobs": [], "keys": [], "seals": [], "checkpoints": [], "proofs": [],
            "publicationProofs": [], "omissions": []
        }),
        json!({
            "format": "r5e.provenance-export/v2",
            "scope": {"query": {}, "at": []},
            "records": [], "blobs": [], "keys": [], "seals": [], "checkpoints": [],
            "proofs": [{"record": sha384_ev, "seal": sha384_ev, "index": 0, "siblings": [sha256_digest]}],
            "publicationProofs": [], "omissions": []
        }),
    ];
    for (idx, b) in bad_bundles.iter().enumerate() {
        let rep = verify_bundle_value(b, &VerifyOptions::default());
        assert_eq!(rep.summary.failed, 1, "bad bundle #{idx}");
        assert_eq!(rep.findings[0].check, "shape", "bad bundle #{idx}");
        assert_eq!(
            rep.findings[0].code, "malformed_bundle",
            "bad bundle #{idx}"
        );
    }

    // 2. Arbitrary non-base definition patterns MUST reject foreign `sha256` refs, key IDs,
    //    cross-chain refs, and hash-tagged digests under `cnsa2-v1`:
    let arb_def_val = json!({
        "format": "r5e.kind-definition/v1",
        "kind": "acme.example/v1/CustomPatterns",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "ev": {"type": "string", "pattern": "^evidence:(sha256|sha384):[0-9a-f]{64,96}$"},
                "kid": {"type": "string", "pattern": "^key:[a-z0-9-]+:(sha256|sha384):[0-9a-f]{64,96}$"},
                "dig": {"type": "string", "pattern": "^(sha256|sha384):[0-9a-f]{64,96}$"},
                "xref": {"type": "string", "pattern": "^chain:evidence:[a-z0-9-]+:[0-9a-f]+/evidence:[a-z0-9-]+:[0-9a-f]+$"}
            }
        }
    });
    let arb_def = ParsedDefinition::parse(encode_canonical_json(&arb_def_val).unwrap().as_bytes())
        .expect("parse arb_def");
    assert!(!arb_def.validate_body_for_suite(&json!({"ev": sha256_ev}), &[], Suite::Cnsa2V1));
    assert!(!arb_def.validate_body_for_suite(&json!({"kid": sha256_kid}), &[], Suite::Cnsa2V1));
    assert!(!arb_def.validate_body_for_suite(&json!({"dig": sha256_digest}), &[], Suite::Cnsa2V1));
    assert!(!arb_def.validate_body_for_suite(
        &json!({"xref": format!("chain:{sha256_ev}/{sha384_ev}")}),
        &[],
        Suite::Cnsa2V1
    ));
    assert!(arb_def.validate_body_for_suite(
        &json!({
            "ev": sha384_ev,
            "kid": format!("key:ml-dsa-87:sha384:{}", "a".repeat(96)),
            "dig": format!("sha384:{}", "b".repeat(96)),
            "xref": format!("chain:{sha384_ev}/{sha384_ev}")
        }),
        &[],
        Suite::Cnsa2V1
    ));

    // 3. Crafted custom `RootsChanged` definition dropping `replaces` + off-stream `RootChangeApproval`
    //    AND custom `Endorsement` definition with non-string `parent: 123` MUST NEVER panic!
    let r1 = MlKey::from_seed(95);
    let r2 = MlKey::from_seed(96);
    let cust = MlKey::from_seed(97);
    let defs = make_hash_neutral_defs();
    let (weak_rc_def_ref, weak_rc_def_blob) = make_blob_384(&json!({
        "format": "r5e.kind-definition/v1",
        "kind": "provenance.r5e.io/v2/RootsChanged",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["authorization", "chain", "roots", "signer", "signerKey", "threshold"],
            "properties": {
                "authorization": {"type": "string"},
                "chain": {"type": "string"},
                "roots": {"type": "array"},
                "signer": {"type": "string"},
                "signerKey": {"type": "object"},
                "threshold": {"type": "integer"}
            }
        }
    }));
    let (weak_end_def_ref, weak_end_def_blob) = make_blob_384(&json!({
        "format": "r5e.kind-definition/v1",
        "kind": "provenance.r5e.io/v2/Endorsement",
        "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["parent", "subject", "kinds", "mayEndorse", "notBefore", "notAfter"],
            "properties": {
                "parent": {"type": "integer"},
                "subject": {"type": "string"},
                "kinds": {"type": "array", "items": {"type": "string"}},
                "mayEndorse": {"type": "boolean"},
                "notBefore": {"type": "string"},
                "notAfter": {"type": "string"}
            }
        }
    }));
    let (prof_ref, prof_blob) = make_profile(&defs, &[&r1.keyid, &r2.keyid, &cust.keyid], &[]);
    let (rc_ref, rc_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "RootsChanged",
            "schemaRef": weak_rc_def_ref,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:start",
            "seq": 3,
            "previous": sha384_ev,
            "capturedAt": "2026-12-03T02:00:00Z",
            "body": {
                "authorization": "quorum",
                "chain": sha384_ev,
                "roots": [{"key": r1.keyid, "publicKey": r1.key_bytes_obj(), "holder": "operator"}],
                "signer": r1.keyid,
                "signerKey": r1.key_bytes_obj(),
                "threshold": 1
            }
        }),
        &[SignerKey::Ml(&r1)],
    );
    let (app_ref, app_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "RootChangeApproval",
            "schemaRef": defs["provenance.r5e.io/v2/RootChangeApproval"].0,
            "profileRef": prof_ref,
            "issuer": r2.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:approval:1",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T02:00:01Z",
            "body": {
                "change": rc_ref,
                "root": r2.keyid,
                "custodian": "urn:r5e:custodian:alice",
                "custodianKey": cust.keyid,
                "custodianPublicKey": cust.key_bytes_obj()
            }
        }),
        &[SignerKey::Ml(&r2), SignerKey::Ml(&cust)],
    );
    let (end_ref, end_rec) = make_record_384(
        &json!({
            "apiVersion": "provenance.r5e.io/v2",
            "kind": "Endorsement",
            "schemaRef": weak_end_def_ref,
            "profileRef": prof_ref,
            "issuer": r1.keyid,
            "actor": "urn:r5e:actor:root",
            "stream": "urn:r5e:stream:demo:auth",
            "seq": 1,
            "previous": null,
            "capturedAt": "2026-12-03T02:00:02Z",
            "body": {
                "parent": 123,
                "subject": r2.keyid,
                "kinds": ["provenance.r5e.io/v2/Observation"],
                "mayEndorse": false,
                "notBefore": "2026-12-03T00:00:00Z",
                "notAfter": "2026-12-04T00:00:00Z"
            }
        }),
        &[SignerKey::Ml(&r1)],
    );
    let crafted = json!({
        "format": "r5e.provenance-export/v2",
        "scope": {"query": {}, "at": []},
        "records": [rc_rec, app_rec, end_rec],
        "blobs": [prof_blob, weak_rc_def_blob, weak_end_def_blob],
        "keys": [r1.key_json(), r2.key_json(), cust.key_json()],
        "seals": [],
        "checkpoints": [],
        "proofs": [],
        "publicationProofs": [],
        "omissions": [],
    });
    let mut opts = VerifyOptions::default();
    opts.trusted_roots = Some([r1.keyid.clone()].into_iter().collect());
    let rep = verify_bundle_value(&crafted, &opts);
    assert_eq!(
        find(&rep.findings, &rc_ref, "body").unwrap().code,
        "core_definition_mismatch"
    );
    assert_eq!(
        find(&rep.findings, &rc_ref, "start").unwrap().code,
        "invalid_start_record"
    );
    let app_f = find(&rep.findings, &app_ref, "start").unwrap();
    assert_eq!(app_f.code, "approval_not_for_quorum_change");
    assert_eq!(app_f.about.as_deref(), Some(rc_ref.as_str()));
    assert_eq!(
        find(&rep.findings, &end_ref, "body").unwrap().code,
        "core_definition_mismatch"
    );
    assert_eq!(
        find(&rep.findings, &end_ref, "authority").unwrap().code,
        "core_definition_mismatch"
    );
}

#[test]
fn a12_two_reader_extension_trust_r5e_endorsement_and_core_pinning_cli_and_wasm() {
    use std::path::PathBuf;
    use std::process::Command;

    let cases_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("r5e-spec")
        .join("cases");
    let bin = env!("CARGO_BIN_EXE_recurse_verify");

    // 1. Same sealed signed extension bundle verified by Reader A (trusts Acme namespace),
    //    Reader B (wrong namespace), and Reader C (zero publisher pins).
    let dir_a = cases_dir.join("extension-two-reader-trusted-publisher");
    let dir_b = cases_dir.join("extension-two-reader-untrusted-publisher");
    let dir_c = cases_dir.join("extension-two-reader-no-publisher-pin");
    let bundle_a = std::fs::read(dir_a.join("bundle.json")).unwrap();
    let bundle_b = std::fs::read(dir_b.join("bundle.json")).unwrap();
    let bundle_c = std::fs::read(dir_c.join("bundle.json")).unwrap();
    assert_eq!(
        bundle_a, bundle_b,
        "Reader A and Reader B must verify the exact same bundle"
    );
    assert_eq!(
        bundle_a, bundle_c,
        "Reader A and Reader C (zero publisher pins) must verify the exact same bundle"
    );

    let meta_a: Value =
        serde_json::from_slice(&std::fs::read(dir_a.join("case.json")).unwrap()).unwrap();
    let meta_b: Value =
        serde_json::from_slice(&std::fs::read(dir_b.join("case.json")).unwrap()).unwrap();
    let meta_c: Value =
        serde_json::from_slice(&std::fs::read(dir_c.join("case.json")).unwrap()).unwrap();

    // Reader A exits 0 (established authority, epoch: ok, membership: ok) with `definitions[0].r5eEndorsed == false`.
    let mut cmd_a = Command::new(bin);
    cmd_a.arg(dir_a.join("bundle.json"));
    for tp in meta_a["trustedProfiles"].as_array().unwrap() {
        cmd_a.args(["--trusted-profile", tp.as_str().unwrap()]);
    }
    for pub_pin in meta_a["trustedPublishers"].as_array().unwrap() {
        cmd_a.args(["--trusted-publisher", pub_pin.as_str().unwrap()]);
    }
    cmd_a.args(["--trusted-chain", meta_a["trustedChain"].as_str().unwrap()]);
    let out_a = cmd_a.output().unwrap();
    assert_eq!(out_a.status.code(), Some(0));
    let rep_a: Value = serde_json::from_slice(&out_a.stdout).unwrap();
    assert_eq!(rep_a["summary"]["failed"], 0);
    assert_eq!(rep_a["summary"]["incomplete"], 0);
    assert_eq!(rep_a["definitions"].as_array().unwrap().len(), 1);
    assert_eq!(rep_a["definitions"][0]["r5eEndorsed"], false);
    assert!(rep_a["definitions"][0]["r5eEndorsementRef"].is_null());
    assert!(
        rep_a["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "epoch" && f["result"] == "ok")
    );
    assert!(
        rep_a["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "membership" && f["result"] == "ok")
    );

    // Reader B (wrong namespace) exits 3 (signature/epoch/membership ok, authority unestablished) and sees identical `definitions`.
    let mut cmd_b = Command::new(bin);
    cmd_b.arg(dir_b.join("bundle.json"));
    for tp in meta_b["trustedProfiles"].as_array().unwrap() {
        cmd_b.args(["--trusted-profile", tp.as_str().unwrap()]);
    }
    for pub_pin in meta_b["trustedPublishers"].as_array().unwrap() {
        cmd_b.args(["--trusted-publisher", pub_pin.as_str().unwrap()]);
    }
    cmd_b.args(["--trusted-chain", meta_b["trustedChain"].as_str().unwrap()]);
    let out_b = cmd_b.output().unwrap();
    assert_eq!(out_b.status.code(), Some(3));
    let rep_b: Value = serde_json::from_slice(&out_b.stdout).unwrap();
    assert_eq!(rep_b["definitions"], rep_a["definitions"]);
    assert!(
        rep_b["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "authority" && f["code"] == "unauthenticated_definition")
    );
    assert!(
        rep_b["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "membership" && f["result"] == "ok")
    );

    // Reader C (zero `--trusted-publisher` pins) exits 3 (start/epoch/membership ok, authority unestablished) and sees identical `definitions`.
    assert!(meta_c["trustedPublishers"].as_array().unwrap().is_empty());
    let mut cmd_c = Command::new(bin);
    cmd_c.arg(dir_c.join("bundle.json"));
    for tp in meta_c["trustedProfiles"].as_array().unwrap() {
        cmd_c.args(["--trusted-profile", tp.as_str().unwrap()]);
    }
    cmd_c.args(["--trusted-chain", meta_c["trustedChain"].as_str().unwrap()]);
    let out_c = cmd_c.output().unwrap();
    assert_eq!(out_c.status.code(), Some(3));
    let rep_c: Value = serde_json::from_slice(&out_c.stdout).unwrap();
    assert_eq!(rep_c["summary"]["failed"], 0);
    assert_eq!(rep_c["definitions"], rep_a["definitions"]);
    assert!(
        rep_c["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "authority" && f["code"] == "unauthenticated_definition")
    );
    assert!(
        rep_c["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "epoch" && f["result"] == "ok")
    );
    assert!(
        rep_c["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "membership" && f["result"] == "ok")
    );

    // 2. R5E-endorsed extension bundle: CLI `--r5e-endorser` sets `r5eEndorsed: true` for BOTH
    //    Reader A (with Acme publisher trust -> exit 0) AND Reader B (without Acme trust -> exit 3,
    //    authority still `unauthenticated_definition` because R5E endorsement is a separate claim).
    let dir_r5e = cases_dir.join("extension-two-reader-r5e-endorsed");
    let meta_r5e: Value =
        serde_json::from_slice(&std::fs::read(dir_r5e.join("case.json")).unwrap()).unwrap();
    let r5e_endorser = meta_r5e["r5eEndorsers"][0].as_str().unwrap();

    let mut cmd_r5e_a = Command::new(bin);
    cmd_r5e_a.arg(dir_r5e.join("bundle.json"));
    for tp in meta_r5e["trustedProfiles"].as_array().unwrap() {
        cmd_r5e_a.args(["--trusted-profile", tp.as_str().unwrap()]);
    }
    for pub_pin in meta_r5e["trustedPublishers"].as_array().unwrap() {
        cmd_r5e_a.args(["--trusted-publisher", pub_pin.as_str().unwrap()]);
    }
    cmd_r5e_a
        .args([
            "--trusted-chain",
            meta_r5e["trustedChain"].as_str().unwrap(),
        ])
        .args(["--r5e-endorser", r5e_endorser]);
    let out_r5e_a = cmd_r5e_a.output().unwrap();
    assert_eq!(out_r5e_a.status.code(), Some(0));
    let rep_r5e_a: Value = serde_json::from_slice(&out_r5e_a.stdout).unwrap();
    assert_eq!(rep_r5e_a["definitions"][0]["r5eEndorsed"], true);
    assert!(rep_r5e_a["definitions"][0]["r5eEndorsementRef"].is_string());

    // Reader B trusts only `r5e.io` publisher + `--r5e-endorser`, NOT Acme's namespace:
    let mut cmd_r5e_b = Command::new(bin);
    cmd_r5e_b.arg(dir_r5e.join("bundle.json"));
    for tp in meta_r5e["trustedProfiles"].as_array().unwrap() {
        cmd_r5e_b.args(["--trusted-profile", tp.as_str().unwrap()]);
    }
    for pub_pin in meta_r5e["trustedPublishers"].as_array().unwrap() {
        let s = pub_pin.as_str().unwrap();
        if s.ends_with("=r5e.io") {
            cmd_r5e_b.args(["--trusted-publisher", s]);
        }
    }
    cmd_r5e_b
        .args([
            "--trusted-chain",
            meta_r5e["trustedChain"].as_str().unwrap(),
        ])
        .args(["--r5e-endorser", r5e_endorser]);
    let out_r5e_b = cmd_r5e_b.output().unwrap();
    assert_eq!(out_r5e_b.status.code(), Some(3));
    let rep_r5e_b: Value = serde_json::from_slice(&out_r5e_b.stdout).unwrap();
    assert_eq!(rep_r5e_b["definitions"], rep_r5e_a["definitions"]);
    assert!(
        rep_r5e_b["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "authority" && f["code"] == "unauthenticated_definition")
    );

    // 3. Invalid `--r5e-endorser` with `=` exits 2 in both CLI and WASM FFI.
    let out_bad_end = Command::new(bin)
        .arg(dir_r5e.join("bundle.json"))
        .args(["--r5e-endorser", "key:ml-dsa-87:sha384:00=r5e.io"])
        .output()
        .unwrap();
    assert_eq!(out_bad_end.status.code(), Some(2));
    let ffi_bad_end: Value = serde_json::from_slice(&verify_v2_ffi_bytes(
        &bundle_a,
        br#"{"r5eEndorsers":["key:ml-dsa-87:sha384:00=r5e.io"]}"#,
    ))
    .unwrap();
    assert_eq!(ffi_bad_end["ok"], json!(false));
    assert_eq!(ffi_bad_end["exitCode"], json!(2));
}
