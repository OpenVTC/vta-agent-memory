//! Provider adapters for the headless daemon (agent connect plan §3.18, step 7.25): `daemon --provider NAME
//! [--model M]` in place of `daemon -- <turn command>`. Each adapter is a row of [`PROVIDERS`]: which model CLI to
//! run in print mode, with which arguments, and where the model goes. The event reaches it as a plain prompt on
//! stdin ([`TurnInput::Prompt`]) and its stdout is the answer, as with any turn command.
//!
//! - **No SDK, no sign-in.** An adapter runs a CLI the owner installed and signed in to; this crate links no
//!   vendor library (`tests/connect_core_is_vendor_neutral.rs` reads this file too) and reads no key. This is the
//!   CLI front-end assumed for the plan's §11 Q6 (f), which is still open: an in-process SDK binding, if the
//!   maintainers choose one, would be another `HostContract` implementation behind a feature.
//! - **Tools.** The daemon never hands a stranger's text to a turn command (it cannot deny tools, D23), so an
//!   adapter only ever runs the owner's own messages and the plugin's fixed control words.
//! - **Recorded, not claimed.** Which combinations have been run, offline and live, and on which versions, is
//!   `docs/host-matrix.md`.

use std::path::PathBuf;
use std::time::Duration;

use crate::daemon::{TurnCommand, TurnInput};
use crate::turn_memory::TurnMemory;

/// How a CLI is made to use the memory server alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictMcp {
    /// The flags before the path of an MCP configuration file; they make the CLI use that file alone.
    File(&'static [&'static str]),
    /// The flags that make the CLI ignore its own configuration and its MCP servers, then the memory server given
    /// in line, as one `-c key=value` override per setting (a TOML value).
    Inline(&'static [&'static str]),
}

/// One model CLI the daemon can drive, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// The name `--provider` takes.
    pub name: &'static str,
    /// The program, found on `PATH`.
    pub program: &'static str,
    /// The arguments before the model.
    pub args: &'static [&'static str],
    /// How the model is passed: after this flag, or as a bare argument when `None`.
    pub model_flag: Option<&'static str>,
    /// Whether the CLI needs a model named (it has no default of its own).
    pub needs_model: bool,
    /// The arguments after the model.
    pub trailing: &'static [&'static str],
    /// How a turn is given the memory tools and no other MCP server. `None` for a CLI with no such route.
    pub strict_mcp: Option<StrictMcp>,
    /// What it is, for `--help` and the error that lists the names.
    pub about: &'static str,
}

/// The adapters. Each reads the prompt on stdin and prints the answer on stdout.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "claude",
        program: "claude",
        // `--no-session-persistence`: the prompt carries the recalled memory and the owner's chat, so the turn keeps
        // no session file of it.
        args: &["-p", "--output-format", "text", "--no-session-persistence"],
        model_flag: Some("--model"),
        needs_model: false,
        trailing: &[],
        // `--allowedTools`: print mode has no one to approve a tool call, so the memory server's are allowed.
        strict_mcp: Some(StrictMcp::File(&[
            "--strict-mcp-config",
            "--allowedTools=mcp__vta-memory",
            "--mcp-config",
        ])),
        about: "Claude Code in print mode (`claude -p`)",
    },
    Provider {
        name: "codex",
        program: "codex",
        args: &["exec", "--skip-git-repo-check"],
        model_flag: Some("-m"),
        needs_model: false,
        trailing: &["-"],
        // `--ignore-user-config`: none of the owner's own MCP servers (`$CODEX_HOME/config.toml`; sign-in is kept).
        // `--ephemeral`: the prompt carries the recalled memory and the owner's chat, so no session file is written.
        // `-s read-only`: the model's own shell commands cannot write. `--disable`: Codex's own tools that reach
        // beyond this computer are on by default with a ChatGPT sign-in and are not MCP servers, so ignoring the
        // configuration leaves them; `apps` alone gives a turn the owner's connected accounts. Two are settings, not
        // features: `web_search`, and `agents.enabled`, which takes the sub-agent tools from the models that
        // `--disable multi_agent` leaves them to. Codex's read-only shell stays, by design (`docs/host-matrix.md`).
        // The memory server then comes in line, with its tools approved, as nothing is there to approve a call in
        // `exec`.
        strict_mcp: Some(StrictMcp::Inline(&[
            "--ignore-user-config",
            "--ephemeral",
            "-s",
            "read-only",
            "--disable",
            "apps",
            "--disable",
            "plugins",
            "--disable",
            "remote_plugin",
            "--disable",
            "browser_use",
            "--disable",
            "browser_use_external",
            "--disable",
            "computer_use",
            "--disable",
            "in_app_browser",
            "--disable",
            "hooks",
            "--disable",
            "multi_agent",
            "--disable",
            "image_generation",
            "-c",
            "web_search=\"disabled\"",
            "-c",
            "agents.enabled=false",
        ])),
        about: "OpenAI Codex CLI, non-interactive (`codex exec -`, the prompt from stdin)",
    },
    Provider {
        name: "ollama",
        program: "ollama",
        args: &["run"],
        model_flag: None,
        needs_model: true,
        trailing: &[],
        strict_mcp: None,
        about: "a local model through Ollama (`ollama run MODEL`)",
    },
    Provider {
        name: "llm",
        program: "llm",
        args: &[],
        model_flag: Some("-m"),
        needs_model: false,
        trailing: &[],
        strict_mcp: None,
        about: "the `llm` CLI, any model its plugins reach (`llm -m MODEL`)",
    },
];

/// The adapter called `name`.
pub fn find(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name == name)
}

impl Provider {
    /// The arguments the CLI is run with, for `model` if one is named.
    pub fn argv(&self, model: Option<&str>) -> anyhow::Result<Vec<String>> {
        let mut argv: Vec<String> = self.args.iter().map(|a| a.to_string()).collect();
        match (model, self.model_flag) {
            (Some(m), Some(flag)) => argv.extend([flag.to_string(), m.to_string()]),
            (Some(m), None) => argv.push(m.to_string()),
            (None, _) if self.needs_model => {
                anyhow::bail!(
                    "the `{}` provider needs a model: add `--model NAME`",
                    self.name
                )
            }
            (None, _) => {}
        }
        argv.extend(self.trailing.iter().map(|a| a.to_string()));
        Ok(argv)
    }

    /// The arguments the CLI is run with when the turn is given the memory tools: [`Self::argv`] with the strict MCP
    /// route before the model. An error for a CLI that has no such route.
    pub fn argv_with_memory(
        &self,
        model: Option<&str>,
        memory: &TurnMemory,
    ) -> anyhow::Result<Vec<String>> {
        let Some(route) = self.strict_mcp else {
            anyhow::bail!(
                "the `{}` provider has no strict MCP flag, so its turn cannot be given the memory tools without a \
                 second owner of the agent's mediator session",
                self.name
            );
        };
        let base = self.argv(model)?;
        let at = self.args.len();
        let mut argv: Vec<String> = base[..at].to_vec();
        match route {
            StrictMcp::File(flags) => {
                argv.extend(flags.iter().map(|a| a.to_string()));
                argv.push(memory.mcp_json.display().to_string());
            }
            StrictMcp::Inline(flags) => {
                argv.extend(flags.iter().map(|a| a.to_string()));
                argv.extend(memory.inline_overrides());
            }
        }
        argv.extend(base[at..].iter().cloned());
        Ok(argv)
    }

    /// [`Self::turn_command`], with the memory tools ([`Self::argv_with_memory`]).
    pub fn turn_command_with_memory(
        &self,
        model: Option<&str>,
        timeout: Duration,
        memory: &TurnMemory,
    ) -> anyhow::Result<(TurnCommand, TurnInput)> {
        Ok((
            TurnCommand {
                program: PathBuf::from(self.program),
                args: self.argv_with_memory(model, memory)?,
                timeout,
            },
            TurnInput::Prompt,
        ))
    }

    /// The turn command and the input form the daemon runs this adapter with.
    pub fn turn_command(
        &self,
        model: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<(TurnCommand, TurnInput)> {
        Ok((
            TurnCommand {
                program: PathBuf::from(self.program),
                args: self.argv(model)?,
                timeout,
            },
            TurnInput::Prompt,
        ))
    }
}

/// The adapter called `name`, or an error that lists the names there are.
pub fn by_name(name: &str) -> anyhow::Result<&'static Provider> {
    find(name).ok_or_else(|| {
        let names: Vec<&str> = PROVIDERS.iter().map(|p| p.name).collect();
        anyhow::anyhow!(
            "no provider called `{name}`; the providers are: {}. Or name any turn command after `--`.",
            names.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_adapter_puts_the_model_where_its_cli_reads_it() {
        let argv = |n: &str, m: Option<&str>| by_name(n).unwrap().argv(m).unwrap();
        assert_eq!(
            argv("claude", None),
            ["-p", "--output-format", "text", "--no-session-persistence"]
        );
        assert_eq!(
            argv("claude", Some("sonnet")),
            [
                "-p",
                "--output-format",
                "text",
                "--no-session-persistence",
                "--model",
                "sonnet"
            ]
        );
        assert_eq!(
            argv("codex", Some("gpt-5")),
            ["exec", "--skip-git-repo-check", "-m", "gpt-5", "-"]
        );
        assert_eq!(argv("ollama", Some("llama3.2")), ["run", "llama3.2"]);
        assert_eq!(argv("llm", None), Vec::<String>::new());
    }

    #[test]
    fn a_cli_with_no_default_model_needs_one_and_an_unknown_name_lists_the_others() {
        let e = by_name("ollama").unwrap().argv(None).unwrap_err();
        assert!(e.to_string().contains("--model"), "{e}");
        let e = by_name("nope").unwrap_err().to_string();
        for p in PROVIDERS {
            assert!(e.contains(p.name), "{e}");
        }
    }

    #[test]
    fn claude_gets_a_strict_mcp_config_before_the_model_and_the_others_say_they_cannot() {
        let cfg = &TurnMemory {
            exe: "/bin/vam".into(),
            config_path: "/c/config.json".into(),
            mcp_json: "/c/daemon-turn/mcp.json".into(),
        };
        let argv = by_name("claude")
            .unwrap()
            .argv_with_memory(Some("sonnet"), cfg)
            .unwrap();
        assert_eq!(
            argv,
            [
                "-p",
                "--output-format",
                "text",
                "--no-session-persistence",
                "--strict-mcp-config",
                "--allowedTools=mcp__vta-memory",
                "--mcp-config",
                "/c/daemon-turn/mcp.json",
                "--model",
                "sonnet"
            ]
        );
        for name in ["ollama", "llm"] {
            let e = by_name(name)
                .unwrap()
                .argv_with_memory(Some("m"), cfg)
                .unwrap_err()
                .to_string();
            assert!(e.contains("no strict MCP flag") && e.contains(name), "{e}");
        }
        // Without memory, nothing changes for anyone.
        assert!(
            !by_name("claude")
                .unwrap()
                .argv(None)
                .unwrap()
                .iter()
                .any(|a| a.contains("mcp"))
        );
    }

    #[test]
    fn codex_gets_the_memory_server_in_line_and_none_of_the_owners_own_before_the_model() {
        let mem = TurnMemory {
            exe: "/bin/vam".into(),
            config_path: "/c/config.json".into(),
            mcp_json: "/c/daemon-turn/mcp.json".into(),
        };
        let argv = by_name("codex")
            .unwrap()
            .argv_with_memory(Some("gpt-5"), &mem)
            .unwrap();
        let mut want: Vec<String> = [
            "exec",
            "--skip-git-repo-check",
            "--ignore-user-config",
            "--ephemeral",
            "-s",
            "read-only",
            "--disable",
            "apps",
            "--disable",
            "plugins",
            "--disable",
            "remote_plugin",
            "--disable",
            "browser_use",
            "--disable",
            "browser_use_external",
            "--disable",
            "computer_use",
            "--disable",
            "in_app_browser",
            "--disable",
            "hooks",
            "--disable",
            "multi_agent",
            "--disable",
            "image_generation",
            "-c",
            "web_search=\"disabled\"",
            "-c",
            "agents.enabled=false",
        ]
        .map(String::from)
        .to_vec();
        want.extend(mem.inline_overrides());
        want.extend(["-m", "gpt-5", "-"].map(String::from));
        assert_eq!(argv, want);
        // Codex's built-in ChatGPT apps reach the owner's connected accounts (Gmail and others), so they are off.
        let disabled: Vec<&str> = argv
            .windows(2)
            .filter(|w| w[0] == "--disable")
            .map(|w| w[1].as_str())
            .collect();
        assert!(disabled.contains(&"apps"), "{argv:?}");
        // Web search is a setting, not a feature: no `--disable` turns it off.
        assert!(
            argv.windows(2)
                .any(|w| w == ["-c", "web_search=\"disabled\""]),
            "{argv:?}"
        );
        // The turn's prompt holds the recalled memory and the chat: Codex writes no session file of it.
        assert!(argv.iter().any(|a| a == "--ephemeral"), "{argv:?}");
        // The config file of the other route is not used: the server is in line, so nothing else names a path.
        assert!(!argv.iter().any(|a| a.ends_with("mcp.json")));
        // Without the memory tools it is as it was.
        assert_eq!(
            by_name("codex").unwrap().argv(None).unwrap(),
            ["exec", "--skip-git-repo-check", "-"]
        );
    }

    /// The installed Codex knows every feature the adapter turns off, and reports it off with the adapter's own flags.
    /// It also reads the adapter's settings: Codex refuses to start on an unknown feature or a value of the wrong kind.
    /// No model runs and no sign-in is needed.
    #[test]
    #[ignore = "needs the Codex CLI on PATH; run it when the Codex version in docs/host-matrix.md moves"]
    fn the_installed_codex_knows_every_feature_the_adapter_turns_off() {
        let Some(StrictMcp::Inline(flags)) = by_name("codex").unwrap().strict_mcp else {
            panic!("the codex adapter gives its flags in line");
        };
        let pairs = |flag: &str| -> Vec<&str> {
            flags
                .windows(2)
                .filter(|w| w[0] == flag)
                .map(|w| w[1])
                .collect()
        };
        let mut codex = std::process::Command::new("codex");
        for setting in pairs("-c") {
            codex.args(["-c", setting]);
        }
        for feature in pairs("--disable") {
            codex.args(["--disable", feature]);
        }
        let out = codex.args(["features", "list"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let list = String::from_utf8(out.stdout).unwrap();
        // Each row is the name, the stage (which may be two words), and whether it is on.
        let row = |name: &str| -> Vec<&str> {
            list.lines()
                .map(|l| l.split_whitespace().collect::<Vec<_>>())
                .find(|w| w.first() == Some(&name))
                .unwrap_or_else(|| panic!("`{name}` is not a Codex feature:\n{list}"))
        };
        for feature in pairs("--disable") {
            let row = row(feature);
            assert_eq!(row.last(), Some(&"false"), "{row:?}");
            assert_ne!(row[1], "removed", "{row:?}");
        }
        // CONTROL: a feature the adapter leaves alone is reported on, so `false` above is the flag's doing.
        assert_eq!(row("shell_tool").last(), Some(&"true"));
    }

    #[test]
    fn every_adapter_reads_a_prompt() {
        for p in PROVIDERS {
            let (turn, input) = p.turn_command(Some("m"), Duration::from_secs(1)).unwrap();
            assert_eq!(input, TurnInput::Prompt, "{}", p.name);
            assert_eq!(turn.program, PathBuf::from(p.program));
        }
    }
}
