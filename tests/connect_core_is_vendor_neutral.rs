//! The agent connect core names no model vendor (agent connect plan §3.18): it imports no Claude, Anthropic,
//! OpenAI or other vendor library or crate, so another host implements against it unchanged. This reads every
//! source file under `src/connect/` and this crate's dependencies, and fails on one.

use std::fs;
use std::path::{Path, PathBuf};

/// Crate names, as a `use` or a path spells them, that belong to a model vendor or its products.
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

/// The vendor crates a line of Rust source names, by its `use`, `extern crate` or a leading `name::` path.
fn vendor_names(line: &str) -> Vec<String> {
    let code = line.split("//").next().unwrap_or("").trim();
    let mut found = Vec::new();
    let roots = ["use ", "pub use ", "extern crate ", "pub(crate) use "];
    let mut candidates: Vec<&str> = roots.iter().filter_map(|r| code.strip_prefix(r)).collect();
    // A fully qualified path anywhere in the line: `anthropic::Client::new()`.
    candidates.extend(
        code.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
            .filter(|w| w.contains("::")),
    );
    for c in candidates {
        let root = c
            .trim_start_matches("::")
            .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if VENDOR_PREFIXES
            .iter()
            .any(|v| root == *v || root.starts_with(&format!("{v}_")))
            && !found.contains(&root)
        {
            found.push(root);
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src/connect") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_core_imports_no_vendor_crate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/connect");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    // The headless daemon front-end (step 7.19) names no vendor either: its model is whatever turn command it runs.
    files.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/daemon.rs"));
    // Its provider adapters (step 7.25) run model CLIs as programs by name; they link and import none.
    files.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/provider.rs"));
    assert!(
        !files.is_empty(),
        "no source found under {}",
        root.display()
    );
    let mut hits = Vec::new();
    for file in &files {
        for (n, line) in fs::read_to_string(file)
            .expect("read source")
            .lines()
            .enumerate()
        {
            for name in vendor_names(line) {
                hits.push(format!("{}:{}: {name}", file.display(), n + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "the agent connect core names a vendor crate:\n{}",
        hits.join("\n")
    );
}

#[test]
fn this_crate_depends_on_no_vendor_crate() {
    let manifest = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .expect("Cargo.toml");
    let hits: Vec<&str> = manifest
        .lines()
        .map(str::trim)
        .filter(|l| {
            let name = l
                .split(['=', ' ', '.'])
                .next()
                .unwrap_or("")
                .replace('-', "_")
                .to_ascii_lowercase();
            VENDOR_PREFIXES
                .iter()
                .any(|v| name == *v || name.starts_with(&format!("{v}_")))
        })
        .collect();
    assert!(hits.is_empty(), "Cargo.toml names a vendor crate: {hits:?}");
}

// The control: the scanner itself catches what the guard is for, and passes what it is not.
#[test]
fn the_scanner_catches_a_vendor_import_and_passes_the_crates_own() {
    assert_eq!(vendor_names("use anthropic::Client;"), vec!["anthropic"]);
    assert_eq!(
        vendor_names("    pub use async_openai::types;"),
        vec!["async_openai"]
    );
    assert_eq!(vendor_names("extern crate claude_sdk;"), vec!["claude_sdk"]);
    assert_eq!(
        vendor_names("let c = openai::Client::new();"),
        vec!["openai"]
    );
    assert!(vendor_names("use crate::store::Store;").is_empty());
    assert!(vendor_names("use vta_sdk::agent_connect::AgentConnect;").is_empty());
    assert!(vendor_names("// use anthropic::Client; is only a comment").is_empty());
    assert!(vendor_names("let claudette = 1;").is_empty());
}
