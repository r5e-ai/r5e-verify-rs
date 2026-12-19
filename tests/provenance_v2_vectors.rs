use r5e_verify_rs::provenance_v2::{
    VerifyOptions, canonical::encode_canonical_json, verify_bundle_bytes,
    wasm_ffi::verify_v2_ffi_bytes,
};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;

fn vectors_root_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("R5E_PROVENANCE_VECTORS_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace parent")
        .join("r5e-spec")
}

fn vectors_cases_dir() -> PathBuf {
    vectors_root_dir().join("cases")
}

#[test]
fn all_provenance_v2_vector_cases_match_expected_reports() {
    let cases_root = vectors_cases_dir();
    let mut entries: Vec<_> = fs::read_dir(&cases_root)
        .expect("read provenance-vectors/cases directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    entries.sort();

    assert_eq!(
        entries.len(),
        85,
        "expected exactly 85 A12 r5e.suite/cnsa2-v1 conformance vector directories"
    );

    let mut failures = Vec::new();
    for case_dir in &entries {
        let name = case_dir.file_name().unwrap().to_string_lossy().to_string();
        let case_meta: Value =
            serde_json::from_slice(&fs::read(case_dir.join("case.json")).expect("read case.json"))
                .expect("parse case.json");
        let bundle_bytes = fs::read(case_dir.join("bundle.json")).expect("read bundle.json");
        let expected_report: Value = serde_json::from_slice(
            &fs::read(case_dir.join("expected-report.json")).expect("read expected-report.json"),
        )
        .expect("parse expected-report.json");

        let mut opts = VerifyOptions::default();
        if case_meta.get("emptyBaseDefinitions") == Some(&Value::Bool(true)) {
            opts.base_definitions = Some(
                r5e_verify_rs::provenance_v2::BaseDefinitions::from_index_and_files(b"{}", &[])
                    .expect("empty base definitions"),
            );
        }
        if let Some(tps) = case_meta.get("trustedProfiles").and_then(Value::as_array) {
            for tp in tps {
                if let Some(s) = tp.as_str() {
                    opts.trusted_profiles.insert(s.to_string());
                }
            }
        }
        if let Some(pubs) = case_meta.get("trustedPublishers").and_then(Value::as_array) {
            for p in pubs {
                if let Some(s) = p.as_str() {
                    opts.trusted_publishers.insert(s.to_string());
                }
            }
        }
        if let Some(endorsers) = case_meta.get("r5eEndorsers").and_then(Value::as_array) {
            for e in endorsers {
                if let Some(s) = e.as_str() {
                    opts.r5e_endorsers.insert(s.to_string());
                }
            }
        }
        if let Some(roots) = case_meta.get("trustedRoots").and_then(Value::as_array) {
            let mut root_set = std::collections::BTreeSet::new();
            for r in roots {
                if let Some(s) = r.as_str() {
                    root_set.insert(s.to_string());
                }
            }
            opts.trusted_roots = Some(root_set);
        }
        if let Some(tc) = case_meta.get("trustedChain").and_then(Value::as_str) {
            opts.trusted_chain = Some(tc.to_string());
        }
        if let Some(ms) = case_meta.get("minStartSeq").and_then(Value::as_u64) {
            opts.min_start_seq = Some(ms);
        }

        let report = verify_bundle_bytes(&bundle_bytes, &opts)
            .unwrap_or_else(|e| panic!("case {name}: bundle failed to read: {e}"));
        let actual_val = report.to_value();

        // Verify canonical JSON round-trips AND matches expected canonical JSON byte-for-byte.
        let canonical_str = report.to_canonical_json();
        let reparsed: Value =
            serde_json::from_str(&canonical_str).expect("canonical report must parse as JSON");
        assert_eq!(reparsed, actual_val, "case {name}: canonical round-trip");
        let expected_canonical = encode_canonical_json(&expected_report)
            .expect("expected-report.json must encode as canonical JSON");

        if canonical_str.as_bytes() != expected_canonical.as_bytes()
            || actual_val != expected_report
        {
            failures.push(format!(
                "=== CASE {name} MISMATCH ===\nACTUAL:\n{}\nEXPECTED:\n{}\n",
                serde_json::to_string_pretty(&actual_val).unwrap(),
                serde_json::to_string_pretty(&expected_report).unwrap()
            ));
        }

        // Verify WASM FFI byte entrypoint produces byte-identical canonical JSON on every standard vector.
        if case_meta.get("emptyBaseDefinitions") != Some(&Value::Bool(true)) {
            let mut ffi_opts = serde_json::Map::new();
            if let Some(tps) = case_meta.get("trustedProfiles") {
                ffi_opts.insert("trustedProfiles".into(), tps.clone());
            }
            if let Some(pubs) = case_meta.get("trustedPublishers") {
                ffi_opts.insert("trustedPublishers".into(), pubs.clone());
            }
            if let Some(endorsers) = case_meta.get("r5eEndorsers") {
                ffi_opts.insert("r5eEndorsers".into(), endorsers.clone());
            }
            if let Some(roots) = case_meta.get("trustedRoots") {
                ffi_opts.insert("trustedRoots".into(), roots.clone());
            }
            if let Some(tc) = case_meta.get("trustedChain") {
                ffi_opts.insert("trustedChain".into(), tc.clone());
            }
            if let Some(ms) = case_meta.get("minStartSeq") {
                ffi_opts.insert("minStartSeq".into(), ms.clone());
            }
            let ffi_resp: Value = serde_json::from_slice(&verify_v2_ffi_bytes(
                &bundle_bytes,
                &serde_json::to_vec(&Value::Object(ffi_opts)).unwrap(),
            ))
            .expect("parse WASM FFI response");
            assert_eq!(ffi_resp["ok"], json!(true), "case {name}: WASM FFI ok");
            assert_eq!(
                ffi_resp["exitCode"],
                json!(report.exit_code(false)),
                "case {name}: WASM FFI exitCode"
            );
            assert_eq!(
                ffi_resp["canonicalReportJson"].as_str().unwrap().as_bytes(),
                expected_canonical.as_bytes(),
                "case {name}: WASM FFI canonicalReportJson byte parity"
            );
        }
    }

    if !failures.is_empty() {
        panic!(
            "{} / {} vector cases differed:\n{}",
            failures.len(),
            entries.len(),
            failures.join("\n")
        );
    }
}

#[test]
fn r5e_api_block0_profile_is_strictly_opt_in_and_matches_canonical_report() {
    use r5e_verify_rs::provenance_v2::wasm_ffi::verify_v2_ffi_bytes;
    use sha2::{Digest, Sha256};
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_recurse_verify");
    let bundle_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("genesis")
        .join("r5e-api")
        .join("block-0-r5e-api.json");
    let bundle_bytes = fs::read(&bundle_path).expect("read block-0-r5e-api.json");
    let expected_sha256 = "c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed";
    let root_key =
        "key:ed25519:sha256:aeb2f4f7d81d87ce8e9f437fa5bada43d41d7cf5badcceffdf37403ddfee53fc";

    // 1. Default `cnsa2-v1` verifier MUST fail closed on legacy SHA-256 Block 0 (exit 1, zero silent fallback).
    let out_default = Command::new(bin)
        .arg(&bundle_path)
        .output()
        .expect("run recurse_verify with default cnsa2-v1 profile");
    assert_eq!(out_default.status.code(), Some(1));
    let rep_default: Value =
        serde_json::from_slice(&out_default.stdout).expect("parse default report");
    assert!(rep_default["summary"]["failed"].as_u64().unwrap() > 0);

    // 1b. Explicit `--suite-profile legacy-v2-sha256` without trust pins keeps empty trust (incomplete, exit 3).
    let out_legacy_empty = Command::new(bin)
        .arg(&bundle_path)
        .args(["--suite-profile", "legacy-v2-sha256"])
        .output()
        .expect("run recurse_verify with legacy suite profile and empty trust");
    assert_eq!(out_legacy_empty.status.code(), Some(3));
    let rep_legacy_empty: Value =
        serde_json::from_slice(&out_legacy_empty.stdout).expect("parse legacy empty-trust report");
    assert_eq!(rep_legacy_empty["summary"]["failed"], 0);
    assert!(rep_legacy_empty["summary"]["incomplete"].as_u64().unwrap() > 0);
    let has_untrusted_pub = rep_legacy_empty["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["check"] == "publication" && f["code"] == "publisher_not_trusted");
    assert!(
        has_untrusted_pub,
        "legacy profile without --profile r5e-api must not trust r5e.io publisher"
    );

    // 2. Explicit `--profile r5e-api` and `--profile=r5e-api` produce 122/0/0 and exact canonical SHA-256.
    for flag_args in [&["--profile", "r5e-api"][..], &["--profile=r5e-api"][..]] {
        let out = Command::new(bin)
            .arg(&bundle_path)
            .args(flag_args)
            .output()
            .expect("run recurse_verify --profile r5e-api");
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let canonical = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        let digest = format!("{:x}", Sha256::digest(canonical));
        assert_eq!(digest, expected_sha256);
        let rep: Value = serde_json::from_slice(canonical).unwrap();
        assert_eq!(rep["summary"]["ok"], 122);
        assert_eq!(rep["summary"]["failed"], 0);
        assert_eq!(rep["summary"]["incomplete"], 0);
    }

    // 3. `--profile r5e-api --root <root>` overrides `--chain` cleanly and matches exact canonical SHA-256.
    let out_root = Command::new(bin)
        .arg(&bundle_path)
        .args(["--profile", "r5e-api", "--root", root_key])
        .output()
        .expect("run recurse_verify --profile r5e-api --root");
    assert_eq!(out_root.status.code(), Some(0));
    let canonical_root = out_root
        .stdout
        .strip_suffix(b"\n")
        .unwrap_or(&out_root.stdout);
    assert_eq!(
        format!("{:x}", Sha256::digest(canonical_root)),
        expected_sha256
    );

    // 4. Unknown and duplicate `--profile` fail closed with exit 2.
    let out_bad = Command::new(bin)
        .arg(&bundle_path)
        .args(["--profile", "unknown"])
        .output()
        .unwrap();
    assert_eq!(out_bad.status.code(), Some(2));

    let out_dup = Command::new(bin)
        .arg(&bundle_path)
        .args(["--profile", "r5e-api", "--profile", "r5e-api"])
        .output()
        .unwrap();
    assert_eq!(out_dup.status.code(), Some(2));

    // 5. WASM FFI `{"profile":"r5e-api"}` matches exact canonical SHA-256 while `{}` fails closed on legacy SHA-256.
    let ffi_default: Value =
        serde_json::from_slice(&verify_v2_ffi_bytes(&bundle_bytes, b"{}")).unwrap();
    assert_eq!(ffi_default["ok"], true);
    assert_eq!(ffi_default["sound"], false);
    assert_eq!(ffi_default["established"], false);

    let ffi_prof: Value = serde_json::from_slice(&verify_v2_ffi_bytes(
        &bundle_bytes,
        br#"{"profile":"r5e-api"}"#,
    ))
    .unwrap();
    assert_eq!(ffi_prof["ok"], true);
    assert_eq!(ffi_prof["established"], true);
    let ffi_canon = ffi_prof["canonicalReportJson"].as_str().unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(ffi_canon.as_bytes())),
        expected_sha256
    );
}

fn decode_hex_bytes(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "even hex length");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (chunk[1] as char).to_digit(16).expect("hex digit") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

#[test]
fn nist_acvp_ml_dsa_87_sigver_vectors_pass() {
    use r5e_verify_rs::provenance_v2::crypto::{
        verify_ml_dsa_87_external_mu, verify_ml_dsa_87_with_context,
    };

    let acvp_path = vectors_root_dir()
        .join("vectors")
        .join("nist-acvp-ml-dsa-87-sigver.json");
    let doc: Value = serde_json::from_slice(&fs::read(&acvp_path).expect("read NIST ACVP vectors"))
        .expect("parse NIST ACVP vectors");
    assert_eq!(doc["algorithm"], "ML-DSA");
    assert_eq!(doc["mode"], "sigVer");
    assert_eq!(doc["revision"], "FIPS204");
    assert_eq!(doc["parameterSet"], "ML-DSA-87");

    let mut total = 0usize;
    let mut passed_count = 0usize;
    let mut failed_count = 0usize;

    for group in doc["testGroups"].as_array().expect("testGroups") {
        let tg_id = group["tgId"].as_u64().expect("tgId");
        let external_mu = group["externalMu"].as_bool().expect("externalMu");
        for tc in group["tests"].as_array().expect("tests") {
            let tc_id = tc["tcId"].as_u64().expect("tcId");
            let expected = tc["testPassed"].as_bool().expect("testPassed");
            let pk = decode_hex_bytes(tc["pk"].as_str().expect("pk"));
            let sig = decode_hex_bytes(tc["signature"].as_str().expect("signature"));

            let actual = if external_mu {
                let mu = decode_hex_bytes(tc["mu"].as_str().expect("mu"));
                verify_ml_dsa_87_external_mu(&pk, &sig, &mu)
            } else {
                let msg = decode_hex_bytes(tc["message"].as_str().expect("message"));
                let ctx = decode_hex_bytes(tc.get("context").and_then(Value::as_str).unwrap_or(""));
                verify_ml_dsa_87_with_context(&pk, &sig, &msg, &ctx)
            };

            assert_eq!(
                actual,
                expected,
                "NIST ACVP ML-DSA-87 sigVer mismatch on tgId={tg_id} tcId={tc_id} (reason={:?})",
                tc.get("reason")
            );
            total += 1;
            if expected {
                passed_count += 1;
            } else {
                failed_count += 1;
            }
        }
    }

    assert_eq!(total, 30, "expected 30 upstream NIST ACVP sigVer cases");
    assert_eq!(passed_count, 6, "expected 6 positive ACVP cases");
    assert_eq!(failed_count, 24, "expected 24 negative ACVP cases");
}

#[test]
fn wycheproof_ml_dsa_87_verify_vectors_pass() {
    use r5e_verify_rs::provenance_v2::crypto::verify_ml_dsa_87_with_context;

    let wp_path = vectors_root_dir()
        .join("vectors")
        .join("wycheproof-ml-dsa-87-verify.json");
    let doc: Value = serde_json::from_slice(&fs::read(&wp_path).expect("read Wycheproof vectors"))
        .expect("parse Wycheproof vectors");
    assert_eq!(doc["algorithm"], "ML-DSA-87");

    let mut total = 0usize;
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;

    for group in doc["testGroups"].as_array().expect("testGroups") {
        let pk = decode_hex_bytes(group["publicKey"].as_str().expect("publicKey"));
        for tc in group["tests"].as_array().expect("tests") {
            let tc_id = tc["tcId"].as_u64().expect("tcId");
            let expected = match tc["result"].as_str().expect("result") {
                "valid" => true,
                "invalid" => false,
                other => panic!("unexpected Wycheproof result '{other}' on tcId={tc_id}"),
            };
            let msg = decode_hex_bytes(tc["msg"].as_str().expect("msg"));
            let sig = decode_hex_bytes(tc["sig"].as_str().expect("sig"));
            let ctx = decode_hex_bytes(tc.get("ctx").and_then(Value::as_str).unwrap_or(""));

            let actual = verify_ml_dsa_87_with_context(&pk, &sig, &msg, &ctx);
            assert_eq!(
                actual,
                expected,
                "Wycheproof ML-DSA-87 verify mismatch on tcId={tc_id} (flags={:?}, comment={:?})",
                tc.get("flags"),
                tc.get("comment")
            );
            total += 1;
            if expected {
                valid_count += 1;
            } else {
                invalid_count += 1;
            }
        }
    }

    assert_eq!(total, 42, "expected 42 upstream C2SP Wycheproof cases");
    assert_eq!(valid_count, 14, "expected 14 valid Wycheproof cases");
    assert_eq!(invalid_count, 28, "expected 28 invalid Wycheproof cases");
}
