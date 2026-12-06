//! The `memories` and `defaultMemory` members of the owner's settings: every case of the shared vector file
//! (`tests/fixtures/agent-connect/settings-memories.json`, written here and copied by Keyring) is driven through the
//! plugin's own settings parser ([`Settings::applied`]) and its slot resolution ([`Slots::build`]), and held to its
//! `expect`. Nothing here is a second parser: a rename of either member fails a case.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Map, Value};
use vta_agent_memory::connect::settings::Settings;
use vta_agent_memory::slots::Slots;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/settings-memories.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
}

#[test]
fn every_case_parses_and_resolves_as_the_vector_says() {
    let v = vectors();
    let own = v["own"].as_str().unwrap();
    let bound: Vec<String> = strings(&v["bound"]).unwrap();
    let ids: Vec<&str> = bound.iter().map(String::as_str).collect();
    assert!(ids.contains(&own), "the vector's own memory is bound");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10, "the vector keeps its cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let payload: &Map<String, Value> = case["payload"].as_object().unwrap();
        let expect = &case["expect"];

        // Applied over settings that already hold a default and memories: the newest settings are the whole truth.
        let before = Settings {
            default_memory: Some("ctx-old".into()),
            memories: Some(vec!["ctx-old".into()]),
            ..Settings::default()
        };
        let s = before.applied(payload);
        assert_eq!(
            s.default_memory,
            expect["defaultMemory"].as_str().map(str::to_string),
            "{name}: defaultMemory"
        );
        assert_eq!(s.memories, strings(&expect["memories"]), "{name}: memories");

        // The save slot, with no names read: the owner's default counts only when it is bound.
        let slots = Slots::build(
            &ids,
            None::<&BTreeMap<String, String>>,
            s.default_memory.as_deref(),
        );
        assert_eq!(
            slots.default_id(),
            expect["defaultSlot"].as_str().unwrap(),
            "{name}: the slot a save goes to"
        );
        assert_eq!(
            slots.resolve(None).unwrap(),
            expect["defaultSlot"].as_str().unwrap(),
            "{name}"
        );
    }
}

/// A control: the same payloads with the members renamed read as absent, which is what a one-sided rename would do.
#[test]
fn a_renamed_member_is_not_read() {
    let v = vectors();
    let case = &v["cases"][0];
    let mut payload = case["payload"].as_object().unwrap().clone();
    let dm = payload.remove("defaultMemory").unwrap();
    let mem = payload.remove("memories").unwrap();
    payload.insert("default_memory".into(), dm);
    payload.insert("memoryList".into(), mem);
    let s = Settings::default().applied(&payload);
    assert_eq!(s.default_memory, None);
    assert_eq!(s.memories, None);
}
