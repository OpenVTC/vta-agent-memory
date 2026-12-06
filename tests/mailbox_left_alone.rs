//! A command, hook or tool that only needs the VTA's memory API does not take the agent's mailbox: the SDK's default
//! connect lists what is waiting there and removes it, so only the session that owns the agent's chat may open the
//! mediator session at all, and it keeps the inbox. Every other connect goes through `Config::connect_without_mailbox`
//! (REST first, then the mediator session that keeps the inbox).

use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_source_file_connects_with_the_default_that_empties_the_mailbox() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            // The default connect (`to_agent_connect()` followed by a connect) is the one that empties the mailbox.
            if code.contains("to_agent_connect().connect()")
                || (code.contains(".to_agent_connect()") && code.contains(".connect()"))
            {
                found.push(format!("{}:{}", file.display(), n + 1));
            }
        }
    }
    assert!(
        found.is_empty(),
        "these connect with the default that empties the mailbox; use Config::connect_without_mailbox: {found:?}"
    );
}

#[test]
fn the_recall_hook_connects_over_rest_only() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    assert!(
        main.contains("open_with(config_path, hook_mode)"),
        "the recall hook must open its store over REST only (open_with(.., hook_mode))"
    );
    let config = std::fs::read_to_string(src.join("config.rs")).unwrap();
    let start = config.find("pub async fn connect_rest_only").unwrap();
    let body = &config[start..config[start..].find("\n    }\n").unwrap() + start];
    assert!(
        !body.contains("keep_inbox") && !body.contains("didcomm"),
        "connect_rest_only must not fall back to a mediator session: {body}"
    );
}
