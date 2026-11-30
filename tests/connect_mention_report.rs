//! The agent's report to its owner about other people's mentions, held to keyring-wallet's shared
//! `mention-report.json` (merged into `feat/agent-connect` by #1200 at `b05fe75a3`): every valid payload reads as its stated report
//! and is what `build` sends for it, every refusal is refused for its stated reason in the stated order, and names'
//! white space is Unicode's White_Space, with U+FEFF refused anywhere.

use std::path::Path;

use serde_json::{Map, Value};
use vta_agent_memory::connect::others::report::{
    MENTION_REPORT, Report, ReportProblem, build, check_payload, is_name_white_space, trim_name,
};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/mention-report.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn obj(v: &Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn problem(code: &str) -> ReportProblem {
    [
        ReportProblem::Version,
        ReportProblem::Missing,
        ReportProblem::ExtraMember,
        ReportProblem::Member,
        ReportProblem::Room,
        ReportProblem::Count,
        ReportProblem::Replied,
    ]
    .into_iter()
    .find(|p| p.code() == code)
    .unwrap_or_else(|| panic!("no problem named {code:?}"))
}

#[test]
fn the_vectors_type_is_the_one_the_agent_sends() {
    assert_eq!(vectors()["type"], MENTION_REPORT);
}

#[test]
fn every_valid_payload_reads_as_its_report_and_is_what_build_sends() {
    let v = vectors();
    let valid = v["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 9);
    for case in valid {
        let r = &case["report"];
        let want = Report {
            member: r["member"].as_str().unwrap().into(),
            room: r["room"].as_str().unwrap().into(),
            count: r["count"].as_u64().unwrap(),
            replied: r["replied"].as_bool().unwrap(),
        };
        assert_eq!(
            check_payload(&obj(&case["payload"])),
            Ok(want.clone()),
            "{}",
            case["name"]
        );
        // What the agent sends for that report is a 1.0 payload Keyring reads back as the same report.
        let sent = build(&want.member, &want.room, want.count, want.replied).unwrap();
        assert_eq!(sent["version"], "1.0", "{}", case["name"]);
        assert_eq!(check_payload(&sent), Ok(want), "{}", case["name"]);
    }
}

#[test]
fn every_refusal_is_refused_for_its_stated_reason() {
    let v = vectors();
    let refuse = v["refuse"].as_array().unwrap();
    assert_eq!(refuse.len(), 39);
    for case in refuse {
        assert_eq!(
            check_payload(&obj(&case["payload"])),
            Err(problem(case["reason"].as_str().unwrap())),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn white_space_is_unicodes_white_space_and_u_feff_is_refused_anywhere() {
    // The White_Space set is Rust's own, so the vectors' rule and `trim_name` agree on every member of it.
    for ws in [
        '\u{0009}', '\u{000A}', '\u{000B}', '\u{000C}', '\u{000D}', '\u{0020}', '\u{0085}',
        '\u{00A0}', '\u{1680}', '\u{2000}', '\u{200A}', '\u{2028}', '\u{2029}', '\u{202F}',
        '\u{205F}', '\u{3000}',
    ] {
        assert!(is_name_white_space(ws), "U+{:04X}", ws as u32);
        assert_eq!(
            trim_name(&format!("{ws}Dana{ws}")),
            "Dana",
            "U+{:04X}",
            ws as u32
        );
    }
    // U+FEFF is not White_Space, so it is not trimmed, and a name may not hold it anywhere.
    assert!(!is_name_white_space('\u{FEFF}'));
    assert_eq!(
        build("\u{FEFF}Dana Reyes", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    assert_eq!(
        build("Dana\u{FEFF}Reyes", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    assert_eq!(
        build("Dana Reyes", "Book\u{FEFF}club", 1, true),
        Err(ReportProblem::Room)
    );
    // U+0085 is White_Space: trimmed at an end, and refused inside a name as a C1 control.
    assert_eq!(
        build("\u{0085}Dana Reyes\u{0085}", "Book club", 1, true).unwrap()["member"],
        "Dana Reyes"
    );
    assert_eq!(
        build("Dana\u{0085}Reyes", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    // A zero-width space is neither, and stays as written.
    assert_eq!(trim_name("\u{200B}Dana"), "\u{200B}Dana");
    // Control: a plain name with ordinary spaces around it goes, trimmed.
    assert_eq!(
        build("  Dana Reyes ", " Book club", 1, true).unwrap()["member"],
        "Dana Reyes"
    );
}

#[test]
fn build_refuses_what_keyring_would_refuse_rather_than_send_it() {
    assert_eq!(
        build("   ", "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    assert_eq!(
        build("Dana", "Book\nclub", 1, true),
        Err(ReportProblem::Room)
    );
    assert_eq!(
        build("Dana", "Book club", 0, true),
        Err(ReportProblem::Count)
    );
    assert_eq!(
        build("Dana", "Book club", 9_007_199_254_740_992, true),
        Err(ReportProblem::Count)
    );
    let long: String = "M".repeat(201);
    assert_eq!(
        build(&long, "Book club", 1, true),
        Err(ReportProblem::Member)
    );
    // Control: the same report with a good name goes.
    assert!(build("Dana", "Book club", 1, true).is_ok());
}

#[test]
fn the_minor_is_ascii_digits_as_keyring_reads_it_and_an_overflowing_one_is_later() {
    use vta_agent_memory::connect::others::report::{ReportProblem, check_payload};
    let with = |version: &str| -> Map<String, Value> {
        serde_json::json!({ "version": version, "member": "Ana", "room": "Book club", "count": 1, "replied": true })
            .as_object()
            .unwrap()
            .clone()
    };
    for refused in ["1.+1", "1. 1", "1.", "1.1a", "1.-1", "1.١", "2.0", "1"] {
        assert_eq!(
            check_payload(&with(refused)).err(),
            Some(ReportProblem::Version),
            "{refused}"
        );
    }
    // A minor too large to hold is a later one: its extra members are allowed, as for any later minor.
    let mut later = with("1.99999999999999999999999");
    later.insert("extra".into(), Value::Bool(true));
    assert!(check_payload(&later).is_ok());
    // Control: 1.0 and 1.7 read, and 1.0 refuses an extra member.
    assert!(check_payload(&with("1.0")).is_ok() && check_payload(&with("1.7")).is_ok());
    let mut extra = with("1.0");
    extra.insert("extra".into(), Value::Bool(true));
    assert_eq!(
        check_payload(&extra).err(),
        Some(ReportProblem::ExtraMember)
    );
}
