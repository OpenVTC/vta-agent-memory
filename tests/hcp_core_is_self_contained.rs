//! The HCP core (`src/hcp/`) is self-contained: it uses vta-sdk and a few general-purpose crates, and nothing else
//! of this crate — not `crate::connect`, `crate::config` or `crate::server`. So it can be reviewed, and moved
//! upstream, on its own, and the adapters onto the agent-connect code stay outside it.
//!
//! This reads every source file under `src/hcp/` and fails on a path into the rest of this crate, on `super::super`,
//! on a vendor crate, and on any dependency of this crate that is not in [`ALLOWED_CRATES`].
#![cfg(feature = "hcp")]

use std::fs;
use std::path::{Path, PathBuf};

/// The crates the core may name. Everything else `Cargo.toml` depends on is refused.
const ALLOWED_CRATES: &[&str] = &[
    "vta_sdk",
    "serde",
    "serde_json",
    "serde_json_canonicalizer",
    "chrono",
    "sha2",
    "getrandom",
    "multibase",
    "tokio",
    "tracing",
];

/// Roots that are not crates: the standard library, and paths relative to the current module.
const LANGUAGE_ROOTS: &[&str] = &["std", "core", "alloc", "self", "Self", "super", "crate"];

/// Crate names, as a `use` or a path spells them, that belong to a model vendor (as the agent-connect core's test).
const VENDOR_PREFIXES: &[&str] = &[
    "anthropic",
    "claude",
    "openai",
    "async_openai",
    "gemini",
    "google_generativeai",
    "mistral",
    "cohere",
    "ollama",
];

/// Every dependency `Cargo.toml` names, normal and dev, with `-` as `_`.
fn dependencies() -> Vec<String> {
    let manifest: toml::Table =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("Cargo.toml")
            .parse()
            .expect("Cargo.toml parses");
    let mut names = Vec::new();
    for section in ["dependencies", "dev-dependencies"] {
        if let Some(t) = manifest.get(section).and_then(|v| v.as_table()) {
            names.extend(t.keys().map(|k| k.replace('-', "_")));
        }
    }
    names
}

/// What is wrong with one line of source, if anything.
fn violations(line: &str, dependencies: &[String]) -> Vec<String> {
    let code = line.split("//").next().unwrap_or("").trim();
    let mut found = Vec::new();
    // Every `a::b` path in the line, a `use` included: the line is split on what cannot be part of a path.
    let paths = code
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .filter(|w| w.contains("::"))
        .map(|w| w.trim_start_matches("::"));
    for path in paths {
        let mut segments = path.split("::");
        let root = segments.next().unwrap_or("");
        let next = segments.next().unwrap_or("");
        if root == "crate" && next != "hcp" {
            found.push(format!("`crate::{next}` is outside the HCP core"));
        }
        if root == "super" && next == "super" {
            found.push("`super::super` reaches out of the HCP core".to_string());
        }
        let lower = root.to_ascii_lowercase();
        if VENDOR_PREFIXES
            .iter()
            .any(|v| lower == *v || lower.starts_with(&format!("{v}_")))
        {
            found.push(format!("`{root}` is a vendor crate"));
        }
        if !LANGUAGE_ROOTS.contains(&root)
            && !ALLOWED_CRATES.contains(&root)
            && dependencies.iter().any(|d| d == root)
        {
            found.push(format!("`{root}` is not a crate the HCP core may use"));
        }
    }
    // `use foo;` / `extern crate foo;` with no `::`.
    for prefix in ["use ", "pub use ", "pub(crate) use ", "extern crate "] {
        if let Some(rest) = code.strip_prefix(prefix) {
            let root = rest
                .trim_end_matches(';')
                .split([' ', ':', '{'])
                .next()
                .unwrap_or("");
            if !rest.contains("::")
                && !LANGUAGE_ROOTS.contains(&root)
                && !ALLOWED_CRATES.contains(&root)
            {
                found.push(format!("`{root}` is not a crate the HCP core may use"));
            }
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src/hcp") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_hcp_core_uses_nothing_outside_itself_but_its_allowed_crates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hcp");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(
        files.len() >= 3,
        "no HCP source found under {}",
        root.display()
    );
    let deps = dependencies();
    let mut hits = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read source");
        for (n, line) in text.lines().enumerate() {
            for v in violations(line, &deps) {
                hits.push(format!("{}:{}: {v}", file.display(), n + 1));
            }
        }
        // Another file pulled in by path would escape the walk above.
        assert!(
            !text.contains("#[path"),
            "{}: a #[path] module",
            file.display()
        );
        assert!(
            !text.contains("include!("),
            "{}: an include!",
            file.display()
        );
    }
    assert!(
        hits.is_empty(),
        "the HCP core reaches outside itself:\n{}",
        hits.join("\n")
    );
}

#[test]
fn every_allowed_crate_is_a_dependency() {
    let deps = dependencies();
    for c in ALLOWED_CRATES {
        assert!(
            deps.iter().any(|d| d == c),
            "{c} is allowed but not in Cargo.toml"
        );
    }
}

// The control: the scanner catches what the guard is for, and passes what it is not.
#[test]
fn the_scanner_catches_each_way_out_and_passes_the_cores_own() {
    let deps = dependencies();
    let bad = |l: &str| !violations(l, &deps).is_empty();
    assert!(bad("use crate::connect::pairing::encode_from;"));
    assert!(bad("use crate::config::write_owner_only;"));
    assert!(bad("    let s = crate::server::MemoryServer::new();"));
    assert!(bad("use super::super::store::Store;"));
    assert!(bad("use anthropic::Client;"));
    assert!(bad("use rmcp::model::Tool;"));
    assert!(bad("use vti_secrets::IntegrationOnboarding;"));
    assert!(bad("let u = url::Url::parse(s);"));
    assert!(bad("use anyhow;"));

    assert!(!bad("use crate::hcp::wire::TrustTaskDoc;"));
    assert!(!bad("use super::uris;"));
    assert!(!bad("use std::fmt;"));
    assert!(!bad("use vta_sdk::trust_task_sign::sign_in_place_with;"));
    assert!(!bad(
        "    serde_json::from_value(v).map_err(|e| WireError::Malformed(e.to_string()))"
    ));
    assert!(!bad(
        "            WireError::Malformed(why) => write!(f, \"{why}\"),"
    ));
    assert!(!bad("// use crate::connect::host; is only a comment"));
}
