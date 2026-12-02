//! The HCP wire types against VTI's own A9 demo transcript: every document the VTA sends or receives in the V0 demo,
//! vendored unmodified at the commit `tests/fixtures/hcp/vta-a9/SOURCE.json` names. Each document parses into
//! `hcp::wire`, comes back out unchanged, and validates against the vendored schema for its type.
//!
//! The transcript is redacted (`<agent>`, `<time>`, `urn:uuid:id-7`, …). Parsing and round-tripping use it as it
//! is; validation fills each placeholder with a value of the right form first, as the TS client's fake VTA does, so
//! the schemas' patterns and formats are checked too.
#![cfg(feature = "hcp")]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::{
    ConsentGranted, EntriesQuery, EntriesQueryResponse, GrantRequest, GrantResponse, GrantsRevoked,
    GrantsRevokedAck, NextStep, NextStepHint, QueryEntry, TrustTaskDoc, TrustTaskError,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hcp")
}

fn golden_text() -> String {
    fs::read_to_string(fixtures().join("vta-a9/hcp_demo.transcript.golden.txt"))
        .expect("the A9 golden")
}

/// One document of the transcript, with the section it is in and the direction its heading gives.
struct GoldenDoc {
    section: u32,
    from: String,
    type_uri: String,
    json: Value,
}

/// The transcript's documents in order. A section starts at `=== N. …`; a document at `--> FROM -> TO (CARRIER)
/// TYPE`, and runs to the first line that is exactly `}`.
fn golden() -> Vec<GoldenDoc> {
    let text = golden_text();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut section = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("=== ") {
            section = rest
                .split('.')
                .next()
                .unwrap()
                .parse()
                .expect("section number");
        } else if let Some(rest) = line.strip_prefix("--> ") {
            let (from, rest) = rest.split_once(" -> ").expect("an arrow");
            let type_uri = rest.rsplit(' ').next().unwrap().to_string();
            let end = (i + 1..lines.len())
                .find(|&j| lines[j] == "}")
                .expect("the document's end");
            let json =
                serde_json::from_str(&lines[i + 1..=end].join("\n")).expect("a JSON document");
            out.push(GoldenDoc {
                section,
                from: from.to_string(),
                type_uri,
                json,
            });
            i = end;
        }
        i += 1;
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect("fixture")).expect("fixture JSON")
}

#[test]
fn golden_is_the_pinned_vti_file() {
    let source = read_json(&fixtures().join("vta-a9/SOURCE.json"));
    assert_eq!(source["commit"], "3a1abb27d4e9ef4f938a356501f67523b5b6f533");
    let files = source["files"].as_object().expect("files");
    assert_eq!(files.len(), 1);
    let bytes = fs::read(fixtures().join("vta-a9/hcp_demo.transcript.golden.txt")).unwrap();
    assert_eq!(
        sha256_hex(&bytes),
        "68160e2f563e1ecf96d742aa8414027a6aba3c5b1eb1dcc48309b17fe9192f5c",
        "the golden differs from VTI's at the pinned commit"
    );
    assert_eq!(files["hcp_demo.transcript.golden.txt"], sha256_hex(&bytes));

    // 18 sections, numbered in order.
    let sections: Vec<u32> = golden_text()
        .lines()
        .filter_map(|l| l.strip_prefix("=== "))
        .map(|r| r.split('.').next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(sections, (1..=18).collect::<Vec<_>>());
}

#[test]
fn bundles_are_the_pinned_files() {
    let root = fixtures().join("bundles");
    let source = read_json(&root.join("SOURCE.json"));
    let mut listed = BTreeSet::new();
    for s in source["sources"].as_array().expect("sources") {
        assert!(
            s["commit"].as_str().is_some_and(|c| c.len() == 40),
            "a full commit: {s}"
        );
        for (file, sha) in s["files"].as_object().expect("files") {
            let bytes = fs::read(root.join(file))
                .unwrap_or_else(|_| panic!("{file} is listed but missing"));
            assert_eq!(
                &sha256_hex(&bytes),
                sha,
                "{file} differs from its pinned upstream file"
            );
            listed.insert(file.clone());
        }
    }
    // Every vendored schema is accounted for.
    let mut on_disk = BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().unwrap() != "SOURCE.json" {
                on_disk.insert(
                    p.strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    assert_eq!(listed, on_disk);
}

/// Parse `payload` as `T`, serialise it back, and require the same JSON.
fn round_trip<T: Serialize + DeserializeOwned>(what: &str, payload: &Value) {
    let typed: T = serde_json::from_value(payload.clone())
        .unwrap_or_else(|e| panic!("{what}: {e}\n{payload:#}"));
    let back = serde_json::to_value(&typed).unwrap();
    assert_eq!(&back, payload, "{what} does not round-trip");
}

/// The types the agent client sends, receives or reads, and the wire type that holds each one's payload.
fn round_trip_typed(type_uri: &str, what: &str, payload: &Value) -> bool {
    match type_uri {
        uris::GRANTS_REQUEST => round_trip::<GrantRequest>(what, payload),
        uris::GRANTS_REQUEST_RESPONSE => round_trip::<GrantResponse>(what, payload),
        uris::ENTRIES_QUERY => round_trip::<EntriesQuery>(what, payload),
        uris::ENTRIES_QUERY_RESPONSE => round_trip::<EntriesQueryResponse>(what, payload),
        uris::GRANTS_REVOKED => round_trip::<GrantsRevoked>(what, payload),
        uris::GRANTS_REVOKED_RESPONSE => round_trip::<GrantsRevokedAck>(what, payload),
        uris::TASK_CONSENT_GRANTED => round_trip::<ConsentGranted>(what, payload),
        uris::TRUST_TASK_NEXT_STEP => round_trip::<NextStep>(what, payload),
        uris::TRUST_TASK_ERROR => round_trip::<TrustTaskError>(what, payload),
        _ => return false,
    }
    true
}

#[test]
fn every_golden_document_parses_and_round_trips() {
    let docs = golden();
    assert_eq!(docs.len(), 46, "the transcript's document count");
    let mut typed = BTreeSet::new();
    let mut envelope_only = BTreeSet::new();
    for (n, d) in docs.iter().enumerate() {
        let what = format!("document {n} (§{}, {})", d.section, d.type_uri);
        let doc =
            TrustTaskDoc::from_json(&d.json.to_string()).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            doc.type_uri, d.type_uri,
            "{what}: the heading names another type"
        );
        assert_eq!(
            serde_json::to_value(&doc).unwrap(),
            d.json,
            "{what}: the envelope does not round-trip"
        );
        if round_trip_typed(&d.type_uri, &what, &doc.payload) {
            typed.insert(d.type_uri.as_str());
        } else {
            envelope_only.insert(d.type_uri.as_str());
        }
    }
    // Every type the agent meets in the transcript has a payload type here.
    assert_eq!(
        typed,
        BTreeSet::from([
            uris::GRANTS_REQUEST,
            uris::GRANTS_REQUEST_RESPONSE,
            uris::ENTRIES_QUERY,
            uris::ENTRIES_QUERY_RESPONSE,
            uris::GRANTS_REVOKED,
            uris::GRANTS_REVOKED_RESPONSE,
            uris::TRUST_TASK_NEXT_STEP,
            uris::TRUST_TASK_ERROR,
        ])
    );
    // The rest are Keyring's and the VTA's business; the agent never builds or reads their payloads.
    assert_eq!(
        envelope_only,
        BTreeSet::from([
            "https://trusttasks.org/spec/task-consent/request/0.1",
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            "https://trusttasks.org/spec/task-consent/decision/0.2#response",
            "https://trusttasks.org/spec/hcp/entries/create/0.1",
            "https://trusttasks.org/spec/hcp/entries/create/0.1#response",
            uris::GRANTS_REVOKE,
            "https://trusttasks.org/spec/hcp/grants/revoke/0.1#response",
            "https://trusttasks.org/spec/hcp/audit/read/0.1",
            "https://trusttasks.org/spec/hcp/audit/read/0.1#response",
            "https://trusttasks.org/spec/hcp/disclosures/summary/0.1",
            "https://trusttasks.org/spec/hcp/disclosures/summary/0.1#response",
        ])
    );
}

/// The transcript's placeholders, filled with values of the form each stands for.
fn fill(value: &Value) -> Value {
    const DIDS: [(&str, &str); 4] = [
        (
            "<agent>",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        ),
        (
            "<other-agent>",
            "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
        ),
        (
            "<vta>",
            "did:webvh:QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG:vta.example.org",
        ),
        (
            "<keyring>",
            "did:key:z6MknyZhxYKizGbyKw4ZhfNgock231itYRvj3xcyCT6Pqj6A",
        ),
    ];
    match value {
        Value::Array(a) => Value::Array(a.iter().map(fill).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), fill(v))).collect()),
        Value::String(s) => {
            if s == "<time>" {
                return json!("2026-11-30T12:00:00Z");
            }
            if let Some(n) = s.strip_prefix("urn:uuid:id-") {
                let n: u64 = n.parse().expect("a numbered id");
                return json!(format!("urn:uuid:00000000-0000-4000-8000-{n:012}"));
            }
            if let Some(n) = s
                .strip_prefix("urn:vti:hcp:subject:<hex-")
                .and_then(|r| r.strip_suffix('>'))
            {
                return json!(format!("urn:vti:hcp:subject:{}{n:0>2}", "0f".repeat(31)));
            }
            for (placeholder, did) in DIDS {
                if let Some(rest) = s.strip_prefix(placeholder) {
                    return json!(format!("{did}{rest}"));
                }
            }
            value.clone()
        }
        _ => value.clone(),
    }
}

/// The schema a document of `type_uri` carries its payload under, from the vendored bundles.
fn schema_for(type_uri: &str) -> Option<Value> {
    let root = fixtures().join("bundles");
    let bundle = |path: &str, response: bool| {
        let b = read_json(&root.join(path));
        let s = if response {
            &b["responseSchema"]
        } else {
            &b["schema"]
        };
        assert!(
            s.is_object(),
            "{path} has no {} schema",
            if response { "response" } else { "request" }
        );
        s.clone()
    };
    let (base, response) = (uris::base(type_uri), uris::is_response(type_uri));
    Some(match base {
        uris::GRANTS_REQUEST => bundle("hcp/grants/request/0.1.bundle.json", response),
        uris::ENTRIES_QUERY => bundle("hcp/entries/query/0.1.bundle.json", response),
        uris::GRANTS_REVOKE => bundle("hcp/grants/revoke/0.1.bundle.json", response),
        uris::GRANTS_REVOKED => bundle("hcp/grants/revoked/0.1.bundle.json", response),
        uris::DIRECTIVES_SET => bundle("hcp/directives/set/0.1.bundle.json", response),
        uris::TASK_CONSENT_GRANTED => bundle("task-consent/granted/0.1.bundle.json", response),
        uris::TRUST_TASK_NEXT_STEP => bundle("trust-task-next-step/0.1.bundle.json", response),
        uris::TRUST_TASK_ERROR => read_json(&root.join("trust-task-error/0.6.payload.schema.json")),
        _ => return None,
    })
}

fn schema_errors(schema: &Value, instance: &Value) -> Vec<String> {
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .expect("a schema that compiles");
    validator
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

#[test]
fn every_golden_document_validates_against_its_bundle() {
    let mut validated = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    for d in golden() {
        let Some(schema) = schema_for(&d.type_uri) else {
            skipped.insert(d.type_uri.clone());
            continue;
        };
        let errors = schema_errors(&schema, &fill(&d.json["payload"]));
        assert!(
            errors.is_empty(),
            "§{} {} from {}: {errors:#?}",
            d.section,
            d.type_uri,
            d.from
        );
        validated.insert(d.type_uri.clone());
    }
    assert_eq!(validated.len(), 10, "validated: {validated:#?}");
    // No vendored bundle for these: the agent neither sends nor reads them (Keyring's and the VTA's documents).
    assert_eq!(
        skipped,
        [
            "https://trusttasks.org/spec/hcp/audit/read/0.1",
            "https://trusttasks.org/spec/hcp/audit/read/0.1#response",
            "https://trusttasks.org/spec/hcp/disclosures/summary/0.1",
            "https://trusttasks.org/spec/hcp/disclosures/summary/0.1#response",
            "https://trusttasks.org/spec/hcp/entries/create/0.1",
            "https://trusttasks.org/spec/hcp/entries/create/0.1#response",
            "https://trusttasks.org/spec/task-consent/decision/0.2",
            "https://trusttasks.org/spec/task-consent/decision/0.2#response",
            "https://trusttasks.org/spec/task-consent/request/0.1",
        ]
        .into_iter()
        .map(String::from)
        .collect::<BTreeSet<_>>()
    );
}

#[test]
fn a_consent_granted_notice_parses_validates_and_round_trips() {
    // Not in the transcript: the VTA's demo sends it to the agent (VTI `hcp_demo.rs`, CONSENT_GRANTED). Shaped
    // by its bundle.
    let payload = json!({
        "status": "granted",
        "payloadDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
        "taskType": uris::GRANTS_REQUEST,
    });
    let errors = schema_errors(&schema_for(uris::TASK_CONSENT_GRANTED).unwrap(), &payload);
    assert!(errors.is_empty(), "{errors:#?}");
    round_trip::<ConsentGranted>("task-consent/granted", &payload);
}

#[test]
fn a_whole_entry_survives_in_a_query_response() {
    // §5: Keyring writes an entry; the VTA's create answer carries it whole. A query answer may carry an entry so
    // (the schema's `anyOf` second branch); every member of it, provenance included, must survive the agent's read.
    let docs = golden();
    let entry = docs
        .iter()
        .find(|d| {
            d.section == 5
                && d.type_uri == "https://trusttasks.org/spec/hcp/entries/create/0.1#response"
        })
        .map(|d| d.json["payload"]["entry"].clone())
        .expect("§5's created entry");
    let mut response = docs
        .iter()
        .find(|d| d.section == 5 && d.type_uri == uris::ENTRIES_QUERY_RESPONSE)
        .map(|d| d.json["payload"].clone())
        .expect("§5's query answer");
    response["entries"]
        .as_array_mut()
        .unwrap()
        .push(entry.clone());

    let parsed: EntriesQueryResponse = serde_json::from_value(response.clone()).unwrap();
    assert!(matches!(parsed.entries[0], QueryEntry::Disclosure(_)));
    let QueryEntry::Entry(whole) = &parsed.entries[1] else {
        panic!("the whole entry was read as a disclosure");
    };
    assert_eq!(
        whole.record["provenance"]["submittedByClient"]["name"],
        "Management Client"
    );
    assert_eq!(serde_json::to_value(&parsed.entries[1]).unwrap(), entry);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), response);

    let errors = schema_errors(
        &schema_for(uris::ENTRIES_QUERY_RESPONSE).unwrap(),
        &fill(&response),
    );
    assert!(errors.is_empty(), "{errors:#?}");

    // And the disclosure the person declared (P0's "a person-declared memory used") reads as one.
    let QueryEntry::Disclosure(d) = &parsed.entries[0] else {
        unreachable!()
    };
    assert_eq!(d.content.value, Some(json!("Prefers a window seat")));
    assert_eq!(d.assertion["declarationType"], "person-declared");
}

#[test]
fn next_step_retry_after_is_integer_seconds() {
    let steps: Vec<_> = golden()
        .into_iter()
        .filter(|d| d.type_uri == uris::TRUST_TASK_NEXT_STEP)
        .collect();
    assert_eq!(steps.len(), 3, "§1, §14 and §15 each hold a request");
    for d in &steps {
        let hint = &d.json["payload"]["expects"][0]["hint"]["retryAfter"];
        assert!(
            hint.is_u64(),
            "§{}: retryAfter is {hint}, not an integer",
            d.section
        );
        let step: NextStep = serde_json::from_value(d.json["payload"].clone()).unwrap();
        assert_eq!(step.retry_after(), Some(5));
        assert_eq!(step.expects[0].type_uri, uris::GRANTS_REQUEST_REQUEST);
    }

    // Anything else is not a hint, and the caller waits its default.
    for bad in [
        json!({ "retryAfter": 5.0 }),
        json!({ "retryAfter": 2.5 }),
        json!({ "retryAfter": "5" }),
        json!({ "retryAfter": "PT5S" }),
        json!({ "retryAfter": 0 }),
        json!({ "retryAfter": -1 }),
        json!({ "retryAfter": 3601 }),
        json!({ "retryAfter": 5, "jitter": 1 }),
        json!({}),
        json!(5),
    ] {
        assert_eq!(NextStepHint::from_hint(&bad), None, "{bad}");
    }
    assert_eq!(
        NextStepHint::from_hint(&json!({ "retryAfter": 1 }))
            .unwrap()
            .retry_after,
        1
    );
    assert_eq!(
        NextStepHint::from_hint(&json!({ "retryAfter": 3600 }))
            .unwrap()
            .retry_after,
        3600
    );
}

// The control: the validation above would catch a document its bundle forbids, formats and patterns included.
#[test]
fn the_validator_refuses_what_the_bundles_forbid() {
    let docs = golden();
    let payload_of = |type_uri: &str| {
        fill(
            &docs
                .iter()
                .find(|d| d.type_uri == type_uri)
                .expect("in the transcript")
                .json["payload"],
        )
    };
    let request = schema_for(uris::GRANTS_REQUEST).unwrap();
    let mut bad = payload_of(uris::GRANTS_REQUEST);
    bad["grantType"] = json!("forever");
    assert!(
        !schema_errors(&request, &bad).is_empty(),
        "an unknown grantType"
    );
    let mut bad = payload_of(uris::GRANTS_REQUEST);
    bad["access"][0]["purposes"][0]["code"] = json!("not a uri");
    assert!(
        !schema_errors(&request, &bad).is_empty(),
        "a purpose code that is not a URI"
    );

    let answer = schema_for(uris::ENTRIES_QUERY_RESPONSE).unwrap();
    let mut bad = payload_of(uris::ENTRIES_QUERY_RESPONSE);
    bad["entries"][0]["useUntil"] = json!("<time>");
    assert!(
        !schema_errors(&answer, &bad).is_empty(),
        "a useUntil that is not a date-time"
    );
    let mut bad = payload_of(uris::ENTRIES_QUERY_RESPONSE);
    bad["retrievalId"] = json!("urn:uuid:id-16");
    assert!(
        !schema_errors(&answer, &bad).is_empty(),
        "a retrievalId that is not a UUID URN"
    );

    let error = schema_for(uris::TRUST_TASK_ERROR).unwrap();
    let mut bad = payload_of(uris::TRUST_TASK_ERROR);
    bad["code"] = json!("invalidToken");
    assert!(
        !schema_errors(&error, &bad).is_empty(),
        "an un-namespaced extended code"
    );
}
