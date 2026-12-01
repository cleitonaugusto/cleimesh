//! Runs `verify_log` over the conformance suite for
//! draft-sahu-agent-action-receipts (github.com/governex/agent-action-receipts-vectors)
//! and compares each vector with the manifest. The suite is not vendored:
//! set SAHU_VECTORS to a checkout to run it; without it the test is skipped.

use cleimesh_receipt::{verify_log, Failure, HeadAssertion};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn kind(f: &Failure) -> &'static str {
    let r = f.reason.as_str();
    if r.contains("step_id") {
        "step_id_repeat"
    } else if r.starts_with("seq gap") {
        "seq_gap"
    } else if r.starts_with("seq repeat") {
        "seq_repeat"
    } else if r.contains("prev_hash") {
        "chain_break"
    } else {
        "sig_failures"
    }
}

#[test]
fn sahu_conformance_suite() {
    let Some(dir) = std::env::var_os("SAHU_VECTORS").map(PathBuf::from) else {
        eprintln!("SAHU_VECTORS not set; skipping");
        return;
    };
    let manifest: Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let key_hex = manifest["test_public_key"].as_str().unwrap();
    let key_bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&key_hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let anchor = VerifyingKey::from_bytes(&key_bytes.try_into().unwrap()).unwrap();
    let mut disagree = 0;
    for v in manifest["vectors"].as_array().unwrap() {
        let file = v["file"].as_str().unwrap();
        let report = verify_log(&std::fs::read(dir.join("vectors").join(file)).unwrap(), &anchor);
        let expect = &v["expect"];
        let sig: BTreeSet<usize> = report.failures.iter().filter(|f| kind(f) == "sig_failures").map(|f| f.line).collect();
        let want_sig: BTreeSet<usize> = expect["sig_failures"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as usize).collect();
        let first = |k: &str| report.failures.iter().filter(|f| kind(f) == k).map(|f| f.line).min();
        let mut ok = sig == want_sig && first("chain_break") == expect["chain_break"].as_u64().map(|n| n as usize);
        for k in ["step_id_repeat", "seq_gap", "seq_repeat"] {
            if let Some(want) = expect.get(k) {
                ok &= first(k) == want.as_u64().map(|n| n as usize);
            }
        }
        if !ok {
            disagree += 1;
        }
        let got: Vec<String> = report.failures.iter().map(|f| format!("{}:{}", f.line, f.reason)).collect();
        println!("{} {} expect={} got={:?}", if ok { "AGREE   " } else { "DISAGREE" }, file, expect, got);
    }
    for h in manifest["head_vectors"].as_array().into_iter().flatten() {
        let (file, log) = (h["file"].as_str().unwrap(), h["log"].as_str().unwrap());
        let got = match HeadAssertion::parse(&std::fs::read_to_string(dir.join("vectors").join(file)).unwrap()).and_then(|a| a.verify(&anchor).map(|_| a)) {
            Err(_) => "invalid",
            Ok(a) if a.matches(&std::fs::read(dir.join("vectors").join(log)).unwrap()) => "match",
            Ok(_) => "mismatch",
        };
        let ok = got == h["expect"].as_str().unwrap();
        if !ok {
            disagree += 1;
        }
        println!("{} {} vs {} expect={} got={}", if ok { "AGREE   " } else { "DISAGREE" }, file, log, h["expect"], got);
    }
    assert_eq!(disagree, 0, "vectors that disagree with the manifest");
}
