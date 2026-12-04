//! `/pair --d63` (the D63 part of commands/pair.md): the phone names the VTA and the granter, so the command no longer has the
//! agent ask the user for DIDs; `--granter-did` and `--vta-did` are mentioned only as optional checks, and the
//! number the terminal shows is kept out of anything the agent repeats.

fn pair_command() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/commands/pair.md"))
        .expect("commands/pair.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The part for `pair --d63`: the default text is the `0.1` flow, where the user does give the DIDs.
fn d63_part() -> String {
    let text = pair_command();
    let at = text.find("## With `--d63`").expect("a --d63 section");
    text[at..].to_string()
}

#[test]
fn the_pair_command_does_not_ask_for_dids_and_keeps_the_asserts_optional() {
    let text = d63_part();
    assert!(text.contains("Do not ask the user for DIDs"), "{text}");
    assert!(text.contains("--granter-did <DID>") && text.contains("optional checks"));
    assert!(
        !text.contains("introduction is refused") && !text.contains("introduction will be refused"),
        "the interim granter flow is gone"
    );
}

#[test]
fn the_pair_command_keeps_the_number_to_the_user_and_says_what_a_wrong_one_costs() {
    let text = d63_part();
    assert!(text.contains("never repeat the number"), "{text}");
    assert!(text.contains("A wrong number ends that code"), "{text}");
}

#[test]
fn the_default_text_is_the_0_1_flow_and_names_d63_as_opt_in() {
    let text = pair_command();
    let default = &text[..text.find("## With `--d63`").unwrap()];
    assert!(
        default.contains("--granter-did <the DID of the administrator key"),
        "{default}"
    );
    assert!(!default.contains("number"), "{default}");
    assert!(text.contains("VTA_AGENT_MEMORY_PAIR_D63=1"));
}
