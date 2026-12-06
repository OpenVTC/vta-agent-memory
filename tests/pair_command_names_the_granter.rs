//! `/pair` (commands/pair.md) must tell the agent to pass `--granter-did` to `pair`: Keyring's introduction is
//! accepted only from the entry's granter, and no VTA answer names it yet (`connect::owner`), so a `/pair` that
//! leaves the flag out pairs an agent that refuses every introduction. The flag itself is covered by
//! `pair_checks_granter_first.rs` and `connect_owner.rs`; this is the instruction that reaches it.

fn pair_command() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/commands/pair.md"))
        .expect("commands/pair.md")
}

#[test]
fn the_pair_command_passes_the_granter_did() {
    let text = pair_command();
    assert!(
        text.contains("--granter-did"),
        "/pair never passes --granter-did"
    );
}

#[test]
fn the_pair_command_says_what_a_missing_granter_costs() {
    let text = pair_command()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("introduction is refused") || text.contains("introduction will be refused"),
        "/pair does not say that without the granter Keyring's introduction is refused"
    );
}
