//! `vta-agent-memory` — durable agent memory backed by a Verifiable Trust
//! Agent.
//!
//! One binary, two front ends, because a Claude Code plugin needs both:
//!
//! - **`serve`** — an MCP server over stdio. What the plugin's `.mcp.json`
//!   launches; gives the model `memory_save` / `memory_recall` / … as tools.
//! - **`recall` / `list` / `forget` / `doctor`** — one-shot commands. Hooks are
//!   shell commands, not MCP calls, so a `SessionStart` hook that pre-loads the
//!   user's memories needs something it can execute and read stdout from. That
//!   is the difference between memory the model has to remember to ask for and
//!   memory that is simply there.
//!
//! Plus **`setup`**, which is what makes the other two need no flags.
//!
//! Logging goes to stderr throughout: in `serve` mode stdout is the MCP
//! JSON-RPC channel, and in `recall` mode stdout is the hook's context payload.
//! Either way, one stray `println!` corrupts it.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use rmcp::ServiceExt;
use rmcp::transport::stdio;

use vta_agent_memory::authorship::Refused;
use vta_agent_memory::bundle::{self, Filter};
use vta_agent_memory::config::{ALLOW_OPERATOR_LOGIN_ENV, Config, operator_login_allowed_by_env};
use vta_agent_memory::fence::{Fence, Provenance};
use vta_agent_memory::record::{self, MemoryKey, MemoryType};
use vta_agent_memory::server::MemoryMcp;
use vta_agent_memory::setup;
use vta_agent_memory::store::Store;

/// The most the `SessionStart` hook puts into a session's context, in bytes,
/// preamble and delimiters included. Saves are bounded, but a context can hold
/// hundreds of memories, including ones stored before those bounds existed or
/// written by another tool, so the rendered total needs a bound of its own.
const MAX_HOOK_CONTEXT_BYTES: usize = 32 * 1024;

/// Room kept free for the truncation marker, so adding it cannot break the cap.
const TRUNCATION_MARKER_RESERVE: usize = 256;

#[derive(Parser, Debug)]
#[command(
    name = "vta-agent-memory",
    version,
    about = "Agent memory stored in your own Verifiable Trust Agent"
)]
struct Cli {
    /// Path to the memory config (default: `~/.config/vta-agent-memory/config.json`).
    #[arg(long, global = true, env = "VTA_AGENT_MEMORY_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Serve the memory tools over MCP on stdio. The default.
    Serve {
        /// Serve the room-only session instead (plan D56): `room_inbox` and `room_reply` only, no memory tools, no
        /// VTA connection.
        #[arg(long)]
        room: bool,
        /// For an MCP host other than Claude Code (plan §3.18, step 7.24): no channel is declared and no event is
        /// pushed; the host polls the `inbox` tool for the owner's messages and answers with `reply`.
        #[arg(long, conflicts_with = "room")]
        no_channel: bool,
    },

    /// The stdio end of the daemon's memory tools for a daemon turn (`daemon --provider claude`): copies bytes to
    /// and from the daemon's memory socket. Opens no connection to the VTA or the mediator; not run by hand.
    #[command(hide = true)]
    MemoryBridge,

    /// Run headless, with no terminal and no MCP host (plan §3.12, step 7.19): own the agent's mediator session as
    /// `serve` does, and hand each message from your Keyring to a turn command, one model turn per message. The
    /// command reads the event as one JSON line on stdin and writes its answer on stdout, which goes back to your
    /// Keyring. `--provider` runs a model CLI (claude, codex, ollama, llm) as the turn command instead, with the
    /// message as a plain prompt. Do not run `serve` for the same agent at the same time: the mediator allows one
    /// session per agent.
    Daemon {
        /// How long one turn may run, in seconds, before it is stopped.
        #[arg(long, default_value_t = vta_agent_memory::daemon::DEFAULT_TURN_TIMEOUT.as_secs())]
        turn_timeout: u64,
        /// A provider adapter in place of a turn command (plan step 7.25): a model CLI in print mode, found on
        /// `PATH` and signed in on its own, that reads the message as a prompt on stdin. One of: claude, codex, ollama, llm.
        #[arg(long, value_name = "NAME", conflicts_with = "turn_command")]
        provider: Option<String>,
        /// The model the provider runs (ollama needs one; the others use their own default without it).
        #[arg(long, value_name = "MODEL", requires = "provider")]
        model: Option<String>,
        /// The turn command and its arguments, after `--`. Run directly, not through a shell.
        #[arg(
            last = true,
            value_name = "COMMAND",
            required_unless_present = "provider"
        )]
        turn_command: Vec<String>,
    },

    /// Start the room-only session (plan D56): Claude Code with only the room server, in room mode, so the room
    /// replies never see the owner's memories. Arguments after `--` go to Claude Code as they are.
    ///
    /// It signs in on its own: it has a Claude Code configuration folder of its own, so its first run asks you to log
    /// in, and a sign-in held in your environment (an ANTHROPIC_* key or an OAuth token variable) is not passed to it.
    RoomSession {
        /// Print the command and write the room server's configuration, without starting Claude Code.
        #[arg(long)]
        print: bool,
        /// More arguments for Claude Code.
        #[arg(last = true)]
        claude_args: Vec<String>,
    },

    /// The `PreToolUse` hook: in room mode, deny every tool but the room server's own (plan D56's second line).
    /// Reads the hook's JSON on standard input.
    HookGate,

    /// Phase 1 of enrolment: mint this machine's agent identity and print the
    /// grant it needs. Needs no credential and no `pnm` — the grant is run by
    /// somebody holding admin, on any machine.
    Init {
        /// The VTA's DID.
        #[arg(long, value_name = "DID")]
        vta_did: String,
        /// The trust context memories will live in. This is the isolation
        /// boundary: an agent scoped elsewhere cannot see them.
        #[arg(long, value_name = "ID")]
        context: String,
        /// Mediator DID, for a VTA whose DID document does not advertise one
        /// (a `did:key` VTA, an airgapped deployment).
        #[arg(long, value_name = "DID")]
        mediator_did: Option<String>,
        /// REST URL, likewise.
        #[arg(long)]
        url: Option<String>,
        /// Replace a pending enrolment or an existing config.
        #[arg(long)]
        force: bool,
    },

    /// Phase 2: connect with the granted identity and keep it. Run this once
    /// somebody has executed the grant `init` printed.
    Connect,

    /// Pair this machine's agent with your Keyring phone: print a link and a
    /// QR code for the phone to scan, then wait for your approval there. Only
    /// your own VTA is contacted: the configured one, or the one you type.
    /// The link keeps the format released apps read until the new one is
    /// switched on (`--d63`).
    Pair {
        /// Your VTA's DID. Needed only when this machine has no config yet;
        /// you are asked to type it again to confirm. With `--d63` it is
        /// optional: your phone names the VTA, and this only makes the pairing
        /// refuse any other.
        #[arg(long, value_name = "DID")]
        vta_did: Option<String>,
        /// A memory capability to ask for (`memory-read`, `memory-write`),
        /// shown on the phone as a starting choice. Repeatable.
        #[arg(long = "capability", value_name = "NAME")]
        capabilities: Vec<String>,
        /// A purpose to ask for (`personalisation`, `taskExecution`). Repeatable.
        #[arg(long = "purpose", value_name = "NAME")]
        purposes: Vec<String>,
        /// How long the link stays valid, in seconds (at most 300).
        #[arg(long, default_value_t = vta_agent_memory::connect::pairing::MAX_LINK_LIFETIME_SECS)]
        lifetime: u64,
        /// Mediator DID, for a VTA whose DID document does not advertise one.
        #[arg(long, value_name = "DID")]
        mediator_did: Option<String>,
        /// REST URL, likewise.
        #[arg(long)]
        url: Option<String>,
        /// The terminal has a light background (the QR code is drawn the
        /// other way round).
        #[arg(long)]
        light_terminal: bool,
        /// The name this agent registers under, which your phone shows. A name other than the default gives the agent
        /// a key of its own, so a second agent can be added at the same VTA (point it at its own config with
        /// `--config`) without replacing the first.
        #[arg(long, default_value = "vta-agent-memory")]
        name: String,
        /// The DID that granted this agent's access (the administrator key on
        /// your phone). Keyring's introduction is accepted only from it, so
        /// without it the agent cannot chat with the phone. With `--d63` it is
        /// optional: your phone names it, and this only makes the pairing
        /// refuse any other.
        #[arg(long, value_name = "DID")]
        granter_did: Option<String>,
        /// Switch on the new pairing link (`/vti/flow/agent-connect/0.2`): your
        /// phone types a number shown here and names the VTA and administrator.
        /// Off by default, because released Keyring apps do not read it yet.
        #[arg(
            long,
            env = "VTA_AGENT_MEMORY_PAIR_D63",
            action = clap::ArgAction::SetTrue,
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        d63: bool,
        /// With `--d63`: the mediator the pairing messages go through: a
        /// registry id or a host. The default is Keyring's own.
        #[arg(long, value_name = "ID_OR_HOST", default_value = "wm")]
        pair_mediator: String,
        /// Replace a pairing still under way, or one that already works for this VTA and name (the old agent's entry
        /// on the VTA is then removed once the new pairing is confirmed; if that fails you are told which entry to
        /// remove in Keyring). Without it, `pair` stops and changes nothing when this VTA already has a pairing.
        #[arg(long)]
        force: bool,
        /// Also write the pairing link, and then its outcome, to this file (readable by you only): the way to see
        /// them on a headless host with no terminal (step 7.19).
        #[arg(long, value_name = "FILE")]
        notice_file: Option<PathBuf>,
    },

    /// Do both phases at once, using a `pnm` login on *this* machine to make
    /// the grant itself. Convenient, but needs an operator credential here —
    /// prefer `init` + `connect` otherwise.
    Setup {
        /// Which VTA — its DID (`did:webvh:…`), or the local `pnm` name.
        /// Omit to use whichever VTA `pnm` treats as the default.
        ///
        /// Prefer the DID: a `pnm` name is a nickname chosen on this machine
        /// and means nothing on any other, so a setup instruction written with
        /// one cannot be copied into a runbook.
        #[arg(long, env = "VTA_AGENT_MEMORY_VTA", value_name = "DID_OR_NAME")]
        vta: Option<String>,
        /// Service name the session is stored under (default `pnm-cli`).
        #[arg(long)]
        service_name: Option<String>,
        /// Trust context to keep memories in. Required when the VTA has more
        /// than one.
        #[arg(long)]
        context: Option<String>,
        /// Authenticate as the operator's own `pnm` session instead of minting
        /// a dedicated, context-scoped agent identity. Stores no key, but the
        /// memory service then inherits the operator's whole reach, so the
        /// server and hook refuse such a config unless
        /// `VTA_AGENT_MEMORY_ALLOW_OPERATOR_LOGIN=1` is set.
        #[arg(long)]
        use_session: bool,
        /// Replace an existing config.
        #[arg(long)]
        force: bool,
    },

    /// Print stored memories for a session-start hook to load.
    Recall {
        /// What to look for. Omit for the most recently updated memories.
        #[arg(long)]
        query: Option<String>,
        /// Narrow to one type: user, feedback, project, reference.
        #[arg(long = "type")]
        kind: Option<String>,
        /// Maximum memories to print.
        #[arg(long)]
        limit: Option<usize>,
        /// `text` (default, human/markdown) or `json` (a Claude Code
        /// `hookSpecificOutput.additionalContext` envelope).
        #[arg(long, default_value = "text")]
        format: OutputFormat,
        /// Include each memory's full body, not just its description.
        #[arg(long)]
        full: bool,
    },

    /// List every stored memory.
    List {
        /// Narrow to one type.
        #[arg(long = "type")]
        kind: Option<String>,
    },

    /// Permanently delete one memory by key.
    Forget {
        /// The memory key, e.g. `feedback/no-pr-attribution`.
        key: String,
    },

    /// Write a signed bundle of this context's memories — to carry to another
    /// context or VTA, or to keep. Format: `docs/memory-bundle.md`.
    Export {
        /// Where to write it. Omit for stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,
        #[command(flatten)]
        filter: FilterArgs,
    },

    /// Verify a bundle and save its memories here, attributed to whoever
    /// originally wrote them. A bundle that fails any check is refused whole.
    Import {
        /// The bundle file, or `-` for stdin.
        file: PathBuf,
        /// Replace memories already here under the same key (the replaced
        /// version is kept in history). Without it they are left alone.
        #[arg(long)]
        replace: bool,
        /// Verify and report what would be imported, writing nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        filter: FilterArgs,
    },

    /// The Data Rooms recall also reads. Read only: recall never writes to a
    /// room.
    Rooms {
        #[command(subcommand)]
        action: RoomsAction,
    },

    /// Check the configured connection and context access.
    Doctor,

    /// Print the instructions the MCP server gives its host, for a host that ignores server instructions: append
    /// them to its own `AGENTS.md`. Connects to nothing. Plain memory by default; name how a paired agent's messages
    /// reach the host to add that part.
    Instructions {
        /// The paired agent's messages are listed by the `inbox` tool, which the host polls (`serve --no-channel`).
        #[arg(long, conflicts_with = "channel")]
        inbox: bool,
        /// The paired agent's messages are pushed as channel notifications (Claude Code's `serve`).
        #[arg(long)]
        channel: bool,
    },

    /// Print the events from your Keyring app not yet shown, one JSON line each, and mark them shown. Never connects:
    /// `serve` owns the agent's mediator session; this reads the inbox it keeps.
    Inbox {
        /// Keep printing new events as they arrive, from where the last reader stopped.
        #[arg(long)]
        follow: bool,
    },

    /// What this machine's agent connect state is, from its files alone (nothing is contacted).
    Status,
}

#[derive(Subcommand, Debug)]
enum RoomsAction {
    /// Have recall read a room. Your VTA must hold the room for you.
    Add {
        /// The room's DID.
        #[arg(long, value_name = "DID")]
        room: String,
        /// The host's DID, which the records are read from.
        #[arg(long, value_name = "DID")]
        host: String,
        /// Which member to read as, if your VTA holds the room for more than one.
        #[arg(long, value_name = "DID")]
        member: Option<String>,
        /// A short name for the room, usable in `sources`.
        #[arg(long)]
        label: Option<String>,
    },
    /// Stop reading a room, by its DID or label.
    Remove { room: String },
    /// Print the rooms recall reads.
    List,
}

/// Which memories `export` or `import` carries. Each option narrows, repeats
/// or takes a comma-separated list, and is ignored when absent.
#[derive(clap::Args, Debug)]
struct FilterArgs {
    /// Memory types: user, feedback, project, reference.
    #[arg(long = "type", value_name = "TYPE")]
    types: Vec<String>,
    /// Bases: declared, observed, verified, inferred, unstated.
    #[arg(long, value_name = "BASIS")]
    basis: Vec<String>,
    /// Statuses: active, deprecated, disputed, retracted.
    #[arg(long, value_name = "STATUS")]
    status: Vec<String>,
}

impl FilterArgs {
    fn parse(&self) -> anyhow::Result<Filter> {
        Filter::parse(&self.types, &self.basis, &self.status).map_err(|e| anyhow::anyhow!(e))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Pin rustls to aws-lc-rs before any TLS object exists. Without it,
    // rustls 0.23 panics on backend auto-detection when both backends are
    // compiled in — which they are, via the resolver's transitive deps.
    vta_sdk::crypto_init::install_default_crypto_provider();
    // The keyring backend the `pnm` session store reads from needs its
    // platform store installed once, before any entry is opened. A failure
    // here is not fatal: only the session rung reads the keyring, so a
    // dedicated-agent config still works on a machine with no usable keyring
    // (a headless box, a locked login session). Warn and carry on — the
    // session rung will fail later with an error that names what it wanted.
    if let Err(e) = vta_sdk::keyring_init::install_default_store() {
        tracing::warn!(error = %e, "no OS keyring available; `pnm` session reuse will not work");
    }

    let cli = Cli::parse();
    let config_path = match &cli.config {
        Some(p) => p.clone(),
        None => Config::default_path()?,
    };
    // stderr as `RUST_LOG` says, and the log file beside the config, so who connected as the agent can be read
    // afterwards (`vta_agent_memory::logging`).
    vta_agent_memory::logging::init(Some(&config_path));
    tracing::info!(config = %config_path.display(), "started");

    match cli.command.unwrap_or(Command::Serve {
        room: false,
        no_channel: false,
    }) {
        Command::Init {
            vta_did,
            context,
            mediator_did,
            url,
            force,
        } => {
            let pending = vta_agent_memory::enrol::init(vta_agent_memory::enrol::InitArgs {
                vta_did,
                context_id: context,
                mediator_did,
                url,
                config_path,
                force,
            })?;
            print_pending(&pending);
            Ok(())
        }
        Command::Connect => {
            let outcome = vta_agent_memory::enrol::connect(vta_agent_memory::enrol::ConnectArgs {
                config_path,
                recall_limit: 8,
            })
            .await?;
            print_setup_outcome(&outcome);
            Ok(())
        }
        Command::Pair {
            vta_did,
            capabilities,
            purposes,
            lifetime,
            mediator_did,
            url,
            light_terminal,
            name,
            granter_did,
            pair_mediator,
            d63,
            force,
            notice_file,
        } => {
            let c = PairCommand {
                config_path,
                vta_did,
                capabilities,
                purposes,
                lifetime,
                mediator_did,
                url,
                light_terminal,
                name,
                granter_did,
                pair_mediator,
                d63,
                force,
                notice_file,
            };
            if c.d63 {
                pair_d63(c).await
            } else {
                pair_v1(c).await
            }
        }
        Command::Setup {
            vta,
            service_name,
            context,
            use_session,
            force,
        } => {
            let outcome = setup::run(setup::SetupArgs {
                vta,
                service_name,
                context,
                use_session,
                config_path,
                force,
            })
            .await?;
            print_setup_outcome(&outcome);
            Ok(())
        }
        Command::Serve {
            room: false,
            no_channel,
        } => serve(&config_path, !no_channel).await,
        Command::Serve { room: true, .. } => serve_room(&config_path).await,
        Command::Daemon {
            turn_timeout,
            provider,
            model,
            turn_command,
        } => {
            let timeout = std::time::Duration::from_secs(turn_timeout);
            // Said here as well as by clap: clap's `requires` is not applied beside the `last` arguments.
            if model.is_some() && provider.is_none() {
                anyhow::bail!(
                    "`--model` names the model of a `--provider`; give one, or drop `--model`"
                );
            }
            let mut memory = false;
            let (turn, input) = match provider {
                Some(name) => {
                    let p = vta_agent_memory::provider::by_name(&name)?;
                    if p.strict_mcp.is_some() {
                        // The turn gets the memory tools through the daemon's own session, never a second one.
                        let exe = std::env::current_exe()?;
                        let mcp =
                            vta_agent_memory::turn_memory::TurnMemory::write(&exe, &config_path)?;
                        memory = true;
                        p.turn_command_with_memory(model.as_deref(), timeout, &mcp)?
                    } else {
                        tracing::warn!(
                            provider = p.name,
                            "this provider has no strict MCP flag: its turns run without the memory tools"
                        );
                        p.turn_command(model.as_deref(), timeout)?
                    }
                }
                None => {
                    let (program, args) = turn_command.split_first().ok_or_else(|| {
                        anyhow::anyhow!("name the turn command after `--`, or a `--provider`")
                    })?;
                    (
                        vta_agent_memory::daemon::TurnCommand {
                            program: program.into(),
                            args: args.to_vec(),
                            timeout,
                        },
                        vta_agent_memory::daemon::TurnInput::Json,
                    )
                }
            };
            daemon(&config_path, turn, input, memory).await
        }
        Command::RoomSession { print, claude_args } => {
            room_session(&config_path, print, &claude_args)
        }
        Command::HookGate => hook_gate(),
        #[cfg(unix)]
        Command::MemoryBridge => vta_agent_memory::turn_memory::bridge(&config_path).await,
        #[cfg(not(unix))]
        Command::MemoryBridge => anyhow::bail!("the daemon's memory bridge needs a unix socket"),
        Command::Recall {
            query,
            kind,
            limit,
            format,
            full,
        } => recall(&config_path, query, kind, limit, format, full).await,
        Command::List { kind } => list(&config_path, kind).await,
        Command::Forget { key } => forget(&config_path, &key).await,
        Command::Export { out, filter } => export(&config_path, out, &filter).await,
        Command::Import {
            file,
            replace,
            dry_run,
            filter,
        } => import(&config_path, &file, replace, dry_run, &filter).await,
        Command::Rooms { action } => rooms(&config_path, action),
        Command::Doctor => doctor(&config_path).await,
        Command::Instructions { inbox, channel } => {
            use vta_agent_memory::server::{Delivery, instructions_text};
            let delivery = match (inbox, channel) {
                (true, _) => Some(Delivery::Inbox),
                (_, true) => Some(Delivery::Channel),
                _ => None,
            };
            println!("{}", instructions_text(delivery));
            Ok(())
        }
        Command::Inbox { follow } => {
            let paths = vta_agent_memory::connect::inbox::Paths::beside(&config_path);
            let mut out = std::io::stdout().lock();
            if follow {
                vta_agent_memory::cli_inbox::follow(&paths, &mut out, || false).await
            } else {
                vta_agent_memory::cli_inbox::print_pending(&paths, &mut out).map(|_| ())
            }
        }
        Command::Status => {
            println!(
                "{}",
                serde_json::to_string_pretty(&vta_agent_memory::cli_inbox::status(&config_path))?
            );
            Ok(())
        }
    }
}

/// Open the configured store. Every non-setup subcommand starts here.
///
/// An operator-login config is refused before connecting unless the
/// environment opts in (see `Identity::ensure_permitted`).
async fn open(config_path: &std::path::Path) -> anyhow::Result<(Config, Store)> {
    open_with(config_path, false).await
}

/// [`open`]; with `rest_only` (a hook) the connect is over REST and never opens a mediator session.
async fn open_with(
    config_path: &std::path::Path,
    rest_only: bool,
) -> anyhow::Result<(Config, Store)> {
    let mut cfg = Config::load(config_path)?;
    cfg.identity
        .ensure_permitted(operator_login_allowed_by_env())?;
    let client = if rest_only {
        cfg.connect_rest_only().await?
    } else {
        cfg.connect_without_mailbox().await?
    };
    // A paired agent reads the memories its entry reaches now, not only those of the day it paired.
    if let Some(next) = vta_agent_memory::bound::refresh(&client, config_path).await {
        cfg.bound_contexts = next;
    }
    // After connecting, which is what rotates a freshly enrolled key.
    let signer = match cfg.signer() {
        Ok(s) => s,
        Err(e) => {
            client.shutdown().await;
            return Err(e);
        }
    };
    let store = Store::new(client, cfg.context_id.clone())
        .with_purpose(cfg.purpose())
        .with_signer(signer)
        .with_bound(cfg.bound_contexts.clone());
    Ok((cfg, store))
}

/// The room-only session's server (plan D56): no VTA connection, no key, no memory tools.
async fn serve_room(config_path: &std::path::Path) -> anyhow::Result<()> {
    let service = vta_agent_memory::room_server::RoomMcp::new(config_path)
        .serve(stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}

/// Start the room-only session (plan D56): [`room_session_command`](vta_agent_memory::room_server::room_session_command),
/// shown with `--print`, run otherwise.
fn room_session(
    config_path: &std::path::Path,
    print: bool,
    claude_args: &[String],
) -> anyhow::Result<()> {
    use vta_agent_memory::room_server::{room_session_command, shown};
    let exe = std::env::current_exe()?;
    let mut command = room_session_command(&exe, config_path, claude_args)?;
    let text = shown(&command);
    if print {
        println!("{text}");
        return Ok(());
    }
    let status = command.status().map_err(|e| {
        anyhow::anyhow!(
            "Claude Code (`claude`) could not be started: {e}. Run it yourself:\n  {text}"
        )
    })?;
    std::process::exit(status.code().unwrap_or(1));
}

/// The `PreToolUse` hook (plan D56): read the hook's JSON, and in room mode print a denial for any tool but the room
/// server's. Never fails the session: an unreadable input denies in room mode and says nothing otherwise.
fn hook_gate() -> anyhow::Result<()> {
    use std::io::Read;
    let room = vta_agent_memory::room_server::is_room_role();
    let mut raw = String::new();
    let _ = std::io::stdin().read_to_string(&mut raw);
    let tool = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| {
            v.get("tool_name")
                .and_then(|t| t.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if let Some(decision) = vta_agent_memory::room_server::hook_decision(room, &tool) {
        println!("{decision}");
    }
    Ok(())
}

async fn serve(config_path: &std::path::Path, channel: bool) -> anyhow::Result<()> {
    // Serve unconditionally. Claude Code starts this at session start and takes
    // what it gets: a process that exits before speaking MCP does not show up as
    // a broken memory service, it shows up as no memory tools at all, and the
    // model then has no way to tell anyone why. Connecting happens on first use.
    let lazy = Arc::new(vta_agent_memory::lazy::LazyStore::new(config_path));
    tracing::info!(
        config = %config_path.display(),
        "serving MCP over stdio; the VTA is contacted on the first memory call"
    );

    let mut paired = paired_session(config_path);
    // One `serve` at a time holds the agent's chat. A later one (another Claude Code session on this machine) goes to
    // standby: the memory tools below still work, but it starts no owner, rooms or channel, and says why.
    let _chat_lock = if paired.is_some() {
        match vta_agent_memory::connect::holder::claim(
            &vta_agent_memory::connect::holder::path_beside(config_path),
            std::process::id(),
            chrono::Utc::now(),
        ) {
            Ok(vta_agent_memory::connect::holder::Claim::Held(lock)) => Some(lock),
            Ok(vta_agent_memory::connect::holder::Claim::Taken(holder)) => {
                let line = holder.map_or_else(
                    || "another serve already holds this agent's chat; this one will not run chat. Memory tools still work here.".to_string(),
                    |h| h.message(),
                );
                eprintln!("vta-agent-memory: {line}");
                tracing::warn!("{line}");
                paired = None;
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not check whether another serve holds this agent's chat; chat is off in this session");
                paired = None;
                None
            }
        }
    } else {
        None
    };
    // This serve owns the agent's chat: its mediator session keeps what was queued while it was away (before the
    // owner connects, and before any memory call can open the session without it).
    if paired.is_some() {
        lazy.keep_inbox();
    }
    // One outbox for the owner and `reply`: a refusal the owner hears stops `reply` too.
    let outbox = Arc::new(std::sync::Mutex::new(
        vta_agent_memory::connect::mediator::Outbox::new(),
    ));
    let mut mcp = MemoryMcp::new(lazy.clone());
    if paired.is_some() {
        mcp = mcp.with_connect(Arc::new(vta_agent_memory::server::ConnectSide {
            config_path: config_path.to_path_buf(),
            outbox: outbox.clone(),
        }));
        if !channel {
            mcp = mcp.without_channel();
        }
    }

    // A paired agent's rooms (plan D53, D56): read here, on the one VTA connection, for the room-only session, and
    // its replies written here. Nothing of a room reaches this session's model: room lines go to the room inbox.
    let rooms_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rooms = paired.clone().map(|session_key| {
        let lazy = lazy.clone();
        let config_path = config_path.to_path_buf();
        let stop = rooms_stop.clone();
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(run_rooms(
                &lazy,
                &config_path,
                &session_key,
                &stop,
            ));
        })
    });

    // A paired agent's one mediator session: owned here, in the background, so `serve` starts whatever the VTA does.
    let owner = paired.map(|_| {
        let lazy = lazy.clone();
        let config_path = config_path.to_path_buf();
        let outbox = outbox.clone();
        tokio::spawn(async move {
            if let Err(e) = run_connect_owner(&lazy, &config_path, outbox).await {
                tracing::warn!(error = %e, "the agent's mediator session stopped");
            }
        })
    });

    // Serve, wait, then shut the transport down *however* serving ended. A
    // bare `?` on `waiting()` would skip teardown on the ordinary
    // EOF/disconnect path, leaving a live mediator socket behind that
    // auto-reconnects and holds the one-per-DID slot.
    let served = async {
        let service = mcp.serve(stdio()).await?;
        service.waiting().await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    // The owner first: it uses the client `lazy` is about to close. Aborted only at an await, never between a seen
    // id's claim and its inbox line, which run without one.
    if let Some(owner) = owner {
        owner.abort();
        let _ = owner.await;
    }
    rooms_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(rooms) = rooms {
        // It looks at the flag at least once a second between passes.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), rooms).await;
    }
    lazy.shutdown().await;
    served
}

/// `daemon` (plan §3.12, step 7.19): the owner's mediator session as `serve` runs it, with a turn command as the host
/// in place of an MCP client ([`vta_agent_memory::daemon`]). Runs until SIGINT or SIGTERM; a stop waits for the turn
/// under way, which `--turn-timeout` bounds. Rooms are not read here: the room-only session runs beside `serve`.
async fn daemon(
    config_path: &std::path::Path,
    turn: vta_agent_memory::daemon::TurnCommand,
    input: vta_agent_memory::daemon::TurnInput,
    memory: bool,
) -> anyhow::Result<()> {
    use vta_agent_memory::daemon::{CommandHost, WATCH_EVERY, deliver_pending};
    if paired_session(config_path).is_none() {
        anyhow::bail!(
            "this agent is not paired with a Keyring yet: run `vta-agent-memory pair` first"
        );
    }
    tracing::info!(
        config = %config_path.display(),
        command = %turn.program.display(),
        "running headless: each message from Keyring is one turn of the turn command"
    );
    // The daemon owns the agent's chat as a `serve` does, and must hold the same lock: otherwise a `serve` started by
    // its own turn command (`claude -p` loads the plugin) or by any Claude Code session takes it, opens a second
    // mediator socket for the same DID and advances the inbox under the daemon. Held for the whole run.
    let _chat_lock = match vta_agent_memory::connect::holder::claim(
        &vta_agent_memory::connect::holder::path_beside(config_path),
        std::process::id(),
        chrono::Utc::now(),
    )? {
        vta_agent_memory::connect::holder::Claim::Held(lock) => lock,
        vta_agent_memory::connect::holder::Claim::Taken(holder) => anyhow::bail!(
            "{}",
            holder.map_or_else(
                || "another process already holds this agent's chat; stop it before starting the daemon".to_string(),
                |h| h.message(),
            )
        ),
    };
    let lazy = Arc::new(vta_agent_memory::lazy::LazyStore::new(config_path));
    // The headless daemon owns the agent's chat (paired, checked above): keep what was queued while it was away.
    lazy.keep_inbox();
    let outbox = Arc::new(std::sync::Mutex::new(
        vta_agent_memory::connect::mediator::Outbox::new(),
    ));
    // The memory tools for the turn, served here over the one session's store, bound before any turn can start and
    // before the owner's session is opened: a bind that fails (a socket path past the platform's limit, a
    // permissions error) then returns before there is a mediator client to shut down.
    let mut memory_socket = None;
    let mut turn_env = Vec::new();
    #[cfg(unix)]
    if memory {
        let listener = vta_agent_memory::turn_memory::bind(config_path)?;
        memory_socket = Some(tokio::spawn(vta_agent_memory::turn_memory::serve_socket(
            listener,
            lazy.clone(),
        )));
        turn_env.push((
            vta_agent_memory::room_server::ROLE_ENV.to_string(),
            vta_agent_memory::turn_memory::TURN_ROLE.to_string(),
        ));
    }
    #[cfg(not(unix))]
    if memory {
        anyhow::bail!("the turn's memory tools need a unix socket; this platform has none");
    }
    let owner = {
        let lazy = lazy.clone();
        let config_path = config_path.to_path_buf();
        let outbox = outbox.clone();
        tokio::spawn(async move {
            if let Err(e) = run_connect_owner(&lazy, &config_path, outbox).await {
                tracing::warn!(error = %e, "the agent's mediator session stopped");
            }
        })
    };

    let paths = vta_agent_memory::connect::inbox::Paths::beside(config_path);
    let host = Arc::new(CommandHost::with_input(turn, input).with_env(turn_env));
    let stop = shutdown_signal();
    tokio::pin!(stop);
    loop {
        let refused = outbox.lock().ok().and_then(|mut o| o.take_unreported());
        if let Some(refusal) = refused {
            tracing::warn!(
                "this agent's last reply to Keyring may not have arrived. {}",
                refusal.line()
            );
        }
        let pass = {
            let (paths, host) = (paths.clone(), host.clone());
            // A pass that panicked is reported like one that failed, and the daemon goes on: a bare `?` here left
            // the owner's mediator client running and never shut down.
            tokio::task::spawn_blocking(move || deliver_pending(&paths, &*host))
                .await
                .unwrap_or_else(|e| Err(anyhow::anyhow!("the inbox pass stopped: {e}")))
        };
        if let Err(e) = pass {
            tracing::warn!(error = %e, "the inbox could not be read; it is tried again");
        }
        for text in host.take_replies() {
            match daemon_reply(&lazy, config_path, &outbox, &text).await {
                Ok(id) => tracing::info!(id = %id, "a reply was handed to the mediator"),
                Err(e) => tracing::warn!(error = %e, "a reply did not go"),
            }
        }
        tokio::select! {
            _ = &mut stop => break,
            _ = tokio::time::sleep(WATCH_EVERY) => {}
        }
    }
    if let Some(socket) = memory_socket {
        socket.abort();
    }
    owner.abort();
    let _ = owner.await;
    lazy.shutdown().await;
    Ok(())
}

/// SIGINT, or SIGTERM where there is one (how a service manager stops the daemon).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// The daemon's reply to the owner's chat: what the `reply` tool sends, built by
/// [`chat_reply`](vta_agent_memory::connect::envelope::chat_reply), on the one mediator session.
async fn daemon_reply(
    lazy: &vta_agent_memory::lazy::LazyStore,
    config_path: &std::path::Path,
    outbox: &std::sync::Mutex<vta_agent_memory::connect::mediator::Outbox>,
    text: &str,
) -> anyhow::Result<String> {
    use vta_agent_memory::connect::mediator::SendError;
    use vta_agent_memory::connect::{envelope, owner};
    let introduced: vta_agent_memory::connect::introduction::Introduction =
        std::fs::read_to_string(owner::introduction_path(config_path))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Keyring has not introduced its chat identity to this agent yet, so there is no one to reply to"
                )
            })?;
    let ready = outbox
        .lock()
        .map_err(|_| anyhow::anyhow!("the outbox lock is poisoned"))?
        .ready(std::time::Instant::now());
    match ready {
        Ok(()) => {}
        Err(SendError::Refused(r)) => anyhow::bail!("{}", r.line()),
        Err(e) => anyhow::bail!("the reply is held: {e:?}"),
    }
    let session_key = lazy.config().await?.identity.session_key.clone();
    let (key, did) = agent_key(lazy, &session_key).await?;
    let store = lazy.store().await?;
    let (id, doc) =
        envelope::chat_reply(&key, &introduced.chat_did, text, chrono::Utc::now()).await?;
    // With waking on, the reply goes by the route that learns its stored id and then asks the owner's mediator to ring
    // the phone; if that route does not carry it, it goes the usual way.
    let private_key = {
        let cfg = lazy.config().await?;
        vta_sdk::session::SessionStore::new(
            &cfg.identity.service_name,
            cfg.identity.sessions_dir.clone(),
        )
        .loaded_session(&session_key)
        .map(|s| s.private_key_multibase)
    };
    let by_wake_route = match private_key {
        Some(private_key_multibase) => {
            vta_agent_memory::connect::wake::send_chat(
                &vta_agent_memory::connect::wake::Agent {
                    did: &did,
                    private_key_multibase: &private_key_multibase,
                },
                &introduced.mediator_did,
                &introduced.chat_did,
                &id,
                envelope::types::CHAT,
                doc.clone(),
            )
            .await
        }
        None => false,
    };
    if !by_wake_route {
        store
            .client()
            .send_message(&introduced.chat_did, envelope::types::CHAT, doc)
            .await
            .map_err(|e| anyhow::anyhow!("the reply did not go: {e}"))?;
    }
    Ok(id)
}

/// Read the offered rooms and write the room session's replies, every [`POLL_INTERVAL`](vta_agent_memory::connect::room_read::POLL_INTERVAL),
/// until `stop`. A room host port that will not start (a process that allows private DID hosts) leaves rooms unread.
async fn run_rooms(
    lazy: &vta_agent_memory::lazy::LazyStore,
    config_path: &std::path::Path,
    session_key: &str,
    stop: &std::sync::atomic::AtomicBool,
) {
    use vta_agent_memory::connect::{room_poll, room_read, room_write};
    let host = match room_write::NetworkHost::new().await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "rooms are not read in this process");
            return;
        }
    };
    room_poll::run_rooms(
        config_path,
        &host,
        stop,
        room_read::POLL_INTERVAL,
        || async {
            let store = lazy.store().await?;
            // Read from the session store on every pass, so a key the VTA rotated is used at once. Missing, it is
            // a warning: the rooms are not read until it is there.
            let (key, agent_did) = agent_key(lazy, session_key).await.inspect_err(|e| {
                tracing::warn!(error = %e, "this agent's key is not available, so the rooms are not read")
            })?;
            Ok(room_poll::Linked {
                vta: room_poll::StoreVta(store),
                key,
                agent_did,
            })
        },
    )
    .await;
}

/// `K_a`'s signing key and DID, from the session store.
async fn agent_key(
    lazy: &vta_agent_memory::lazy::LazyStore,
    session_key: &str,
) -> anyhow::Result<(vta_sdk::trust_task_sign::HolderKey, String)> {
    let cfg = lazy.config().await?;
    let session = vta_sdk::session::SessionStore::new(
        &cfg.identity.service_name,
        cfg.identity.sessions_dir.clone(),
    )
    .loaded_session(session_key)
    .ok_or_else(|| anyhow::anyhow!("no session `{session_key}` in the session store"))?;
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
        &session.client_did,
        &session.private_key_multibase,
    )
    .map_err(|e| anyhow::anyhow!("this agent's key cannot sign: {e}"))?;
    Ok((key, session.client_did))
}

/// The session key of a paired agent (`connect:<vta>`), if this configuration is one.
fn paired_session(config_path: &std::path::Path) -> Option<String> {
    Config::load(config_path)
        .ok()
        .map(|c| c.identity.session_key)
        .filter(|k| k.starts_with("connect:"))
}

/// Run the owner over the client `lazy` connects, until `serve` ends. The pairing is read when the owner opens and
/// again whenever it changes on disk (a new `pair`): the owner is then reopened on the new pairing, on a fresh
/// connection, instead of carrying on with the one `serve` started with.
async fn run_connect_owner(
    lazy: &vta_agent_memory::lazy::LazyStore,
    config_path: &std::path::Path,
    outbox: Arc<std::sync::Mutex<vta_agent_memory::connect::mediator::Outbox>>,
) -> anyhow::Result<()> {
    use vta_agent_memory::connect::owner;
    loop {
        let pairing = owner::pairing_fingerprint(config_path);
        let cfg = lazy.config().await?;
        let session_key = cfg.identity.session_key.clone();
        let session = vta_sdk::session::SessionStore::new(
            &cfg.identity.service_name,
            cfg.identity.sessions_dir.clone(),
        )
        .loaded_session(&session_key)
        .ok_or_else(|| anyhow::anyhow!("no session `{session_key}` in the session store"))?;
        // `K_a`'s key, so the owner answers Keyring's VDC grant with a signed acceptance.
        let agent_key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
            &session.client_did,
            &session.private_key_multibase,
        )
        .map_err(|e| anyhow::anyhow!("this agent's key cannot sign: {e}"))?;
        let mut inbound = owner::Owner::open(
            config_path,
            session.client_did,
            cfg.identity.vta_did.clone(),
            chrono::Utc::now(),
        )?
        .with_agent_key(agent_key)
        // This process runs the agent's session (`serve` holding the chat, or `daemon`): it alone tells Keyring the
        // agent is there.
        .with_heartbeat();
        let mut refusals = owner::Refusals(outbox.clone());
        let mut source = ServeSession {
            lazy,
            vta_did: cfg.identity.vta_did.clone(),
        };
        // Checked before each receive (every `POLL_SECS`), so a new pairing is taken up within about 20 s.
        let changed = || owner::pairing_fingerprint(config_path) != pairing;
        owner::run_reconnecting(&mut source, &mut inbound, &mut refusals, changed).await;
        if owner::pairing_fingerprint(config_path) == pairing {
            return Ok(());
        }
        tracing::info!(
            "the pairing changed on disk; the agent's mediator session reopens on the new one"
        );
        lazy.reload().await;
    }
}

/// The real [`SessionSource`](vta_agent_memory::connect::owner::SessionSource) for `serve`: the lazy store's session,
/// with the mediator found as the SDK's connect finds it, from the pinned VTA's DID document.
struct ServeSession<'a> {
    lazy: &'a vta_agent_memory::lazy::LazyStore,
    vta_did: String,
}

/// The connected store as the owner's port: its client is the one mediator socket.
struct StorePort(std::sync::Arc<vta_agent_memory::store::Store>);

impl vta_agent_memory::connect::mediator::MediatorPort for StorePort {
    fn receive(
        &self,
        timeout_secs: u64,
    ) -> impl std::future::Future<Output = Result<Option<String>, vta_sdk::error::VtaError>> {
        self.0.client().receive_next(timeout_secs)
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: serde_json::Value,
    ) -> impl std::future::Future<Output = Result<(), vta_sdk::error::VtaError>> {
        self.0.client().send_message(recipient, msg_type, body)
    }
}

impl vta_agent_memory::connect::owner::SessionSource for ServeSession<'_> {
    type Port = StorePort;
    async fn connect(&mut self) -> anyhow::Result<(StorePort, String)> {
        let (store, mediator_did) = connect_for_owner(self.lazy, &self.vta_did).await?;
        Ok((StorePort(store), mediator_did))
    }
    async fn reset(&mut self) {
        self.lazy.reset().await;
    }
    async fn sleep(&mut self, wait: std::time::Duration) {
        tokio::time::sleep(wait).await;
    }
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

/// One connect of the owner's session: the store, and the mediator it signs in through, found as the SDK's connect
/// finds it, from the pinned VTA's DID document. Only that mediator's problem reports are believed as refusals of this
/// agent's sends.
async fn connect_for_owner(
    lazy: &vta_agent_memory::lazy::LazyStore,
    vta_did: &str,
) -> anyhow::Result<(std::sync::Arc<vta_agent_memory::store::Store>, String)> {
    let (mediator_did, _) = setup::discover_didcomm_endpoint(vta_did, None, None).await?;
    let store = lazy.store().await?;
    Ok((store, mediator_did))
}

async fn recall(
    config_path: &std::path::Path,
    query: Option<String>,
    kind: Option<String>,
    limit: Option<usize>,
    format: OutputFormat,
    full: bool,
) -> anyhow::Result<()> {
    // `--format json` is the hook path, and a hook has a different contract
    // from a command a person ran. Three consequences, all deliberate:
    //
    // 1. **Never fail the session.** An unreachable VTA, an expired grant, a
    //    machine that has not been set up — none of those are reasons to put an
    //    error in front of someone who just opened a terminal. Report to stderr
    //    and exit 0 with no context.
    // 2. **Say nothing when there is nothing.** Injecting "no memories stored"
    //    into every session is noise that never becomes signal.
    // 3. **Bound what is injected.** It lands in the context before the user
    //    has typed anything, so it is capped at `MAX_HOOK_CONTEXT_BYTES`.
    //
    // The text path keeps ordinary CLI behaviour: a person who ran `recall`
    // wants to know it failed, and wants to be told the context is empty.
    let hook_mode = format == OutputFormat::Json;
    // The room-only session (plan D56) loads no memory: its `SessionStart` hook gets nothing to inject.
    // So is a daemon turn's: the daemon's own session holds the connection, and a second would take it over.
    if vta_agent_memory::room_server::is_room_role()
        || vta_agent_memory::turn_memory::is_turn_role()
    {
        return Ok(());
    }

    let outcome = async {
        // The hook never opens a mediator session (see `Config::connect_rest_only`).
        let (cfg, store) = open_with(config_path, hook_mode).await?;
        let kind = parse_kind(kind.as_deref())?;
        let limit = limit.unwrap_or(cfg.recall_limit);
        let memories = store.memories().join("`, `");
        let result = store
            .recall_bound(&query.unwrap_or_default(), kind, limit)
            .await;
        let recall = finish(store, result).await?;
        unreadable(&recall.unavailable, hook_mode);
        let entries: Vec<_> = recall.hits.iter().map(|(_, h)| &h.entry).collect();
        let empty = entries.is_empty() && recall.refused.is_empty();
        let cap = hook_mode.then_some(MAX_HOOK_CONTEXT_BYTES);
        Ok::<_, anyhow::Error>((
            render_memories(&memories, entries, &recall.refused, full, cap),
            empty,
        ))
    }
    .await;

    let (body, empty) = match outcome {
        Ok(v) => v,
        Err(e) if hook_mode => {
            tracing::warn!(error = %format!("{e:#}"), "memory recall unavailable; starting without it");
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    match format {
        OutputFormat::Text => println!("{body}"),
        OutputFormat::Json if empty => {}
        OutputFormat::Json => {
            // The envelope Claude Code reads for SessionStart hooks.
            let out = serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": body,
                }
            });
            println!("{}", serde_json::to_string(&out)?);
        }
    }
    Ok(())
}

async fn list(config_path: &std::path::Path, kind: Option<String>) -> anyhow::Result<()> {
    let (_cfg, store) = open(config_path).await?;
    let kind = parse_kind(kind.as_deref())?;
    let memories = store.memories().join("`, `");
    let result = store.list_bound(kind).await;
    let spanned = finish(store, result).await?;
    unreadable(&spanned.unavailable, false);
    // In bound order, each memory in key order.
    let (mut entries, mut refused) = (Vec::new(), Vec::new());
    for (_, mut listing) in spanned.found {
        listing.entries.sort_by_key(|e| e.key.to_string());
        entries.extend(listing.entries);
        refused.extend(listing.refused);
    }
    println!(
        "{}",
        render_memories(&memories, entries.iter().collect(), &refused, false, None)
    );
    Ok(())
}

/// Report bound memories a read could not reach while others answered: to the
/// log on the hook path, which must not put errors in front of anyone, and to
/// stderr for a person who ran the command.
fn unreadable(unavailable: &[(String, String)], hook_mode: bool) {
    for (memory, why) in unavailable {
        if hook_mode {
            tracing::warn!(memory = %memory, error = %why, "a bound memory could not be read");
        } else {
            eprintln!("memory `{memory}` could not be read: {why}");
        }
    }
}

async fn forget(config_path: &std::path::Path, key: &str) -> anyhow::Result<()> {
    let (_cfg, store) = open(config_path).await?;
    let parsed = MemoryKey::parse(key)?;
    let result = store.forget(&parsed).await;
    finish(store, result).await?;
    println!("Forgot {parsed}.");
    Ok(())
}

async fn export(
    config_path: &std::path::Path,
    out: Option<PathBuf>,
    filter: &FilterArgs,
) -> anyhow::Result<()> {
    let filter = filter.parse()?;
    let (cfg, store) = open(config_path).await?;
    let result = async {
        let (items, left_out) = store.exportable(&filter).await?;
        let signer = store
            .signer()
            .ok_or_else(|| anyhow::anyhow!("no signing key to sign the bundle with"))?;
        let sealed = bundle::seal(signer, &cfg.context_id, &filter, &items).await?;
        Ok::<_, anyhow::Error>((sealed, items.len(), left_out))
    }
    .await;
    let (sealed, count, left_out) = finish(store, result).await?;

    let text = serde_json::to_string_pretty(&sealed)?;
    match &out {
        Some(path) => write_private(path, &text)?,
        None => println!("{text}"),
    }
    // The report goes to stderr: stdout may be the bundle.
    eprintln!(
        "Exported {count} memor{} from context `{}`{}.",
        if count == 1 { "y" } else { "ies" },
        cfg.context_id,
        out.as_ref()
            .map(|p| format!(" to {}", p.display()))
            .unwrap_or_default()
    );
    if !left_out.is_empty() {
        eprintln!("Left out {}:", left_out.len());
        for r in &left_out {
            eprintln!("  {} — {}", r.key, r.reason);
        }
    }
    Ok(())
}

/// Write `text` to `path` readable by its owner alone: a bundle is the user's
/// memories, which are not for every account on the machine.
fn write_private(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| anyhow::anyhow!("writing {}: {e}", path.display()))?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

async fn import(
    config_path: &std::path::Path,
    file: &std::path::Path,
    replace: bool,
    dry_run: bool,
    filter: &FilterArgs,
) -> anyhow::Result<()> {
    let filter = filter.parse()?;
    let raw = if file.as_os_str() == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
        s
    } else {
        std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?
    };
    // Checked before connecting: a bundle that does not verify needs no VTA
    // to say so.
    let opened = bundle::open(&raw)
        .await
        .map_err(|why| anyhow::anyhow!("the bundle is refused, and nothing was imported: {why}"))?;
    let chosen: Vec<_> = opened
        .memories
        .iter()
        .filter(|m| filter.matches(&m.record))
        .collect();
    println!(
        "Bundle from context `{}`, exported by {} at {}: {} memor{}, all signatures valid.",
        opened.source_context,
        opened.exported_by,
        opened.exported_at,
        opened.memories.len(),
        if opened.memories.len() == 1 {
            "y"
        } else {
            "ies"
        },
    );
    if dry_run {
        for m in &chosen {
            println!("  would import {}", m.key);
        }
        return Ok(());
    }

    let (cfg, store) = open(config_path).await?;
    let result = async {
        let mut report = Vec::new();
        for m in &chosen {
            let outcome = store.import(m, replace).await?;
            report.push((m.key.to_string(), outcome));
        }
        Ok::<_, anyhow::Error>(report)
    }
    .await;
    let report = finish(store, result).await?;

    let mut imported = 0;
    for (key, outcome) in &report {
        match outcome {
            vta_agent_memory::store::SaveOutcome::Saved { .. } => {
                imported += 1;
                println!("  imported {key}");
            }
            vta_agent_memory::store::SaveOutcome::Conflict { .. } if replace => {
                println!("  skipped  {key} — another writer changed it while importing");
            }
            vta_agent_memory::store::SaveOutcome::Conflict { .. } => {
                println!("  skipped  {key} — already here (`--replace` replaces it)");
            }
        }
    }
    println!(
        "Imported {imported} of {} into context `{}`.",
        chosen.len(),
        cfg.context_id
    );
    Ok(())
}

fn rooms(config_path: &std::path::Path, action: RoomsAction) -> anyhow::Result<()> {
    let mut cfg = Config::load(config_path)?;
    match action {
        RoomsAction::Add {
            room,
            host,
            member,
            label,
        } => {
            if !room.starts_with("did:") || !host.starts_with("did:") {
                anyhow::bail!("`--room` and `--host` are DIDs");
            }
            if cfg
                .rooms
                .iter()
                .any(|r| r.room_id == room || (label.is_some() && r.label == label))
            {
                anyhow::bail!("that room, or that label, is already configured");
            }
            cfg.rooms.push(vta_agent_memory::rooms::RoomSource {
                room_id: room.clone(),
                host,
                member,
                label,
            });
            cfg.save(config_path)?;
            println!(
                "Recall now reads room {room}. The memory agent can read it only as a member \
                 persona in a context its grant covers; `doctor` checks, and says what to grant \
                 if it cannot."
            );
        }
        RoomsAction::Remove { room } => {
            let before = cfg.rooms.len();
            cfg.rooms
                .retain(|r| r.room_id != room && r.label.as_deref() != Some(room.as_str()));
            if cfg.rooms.len() == before {
                anyhow::bail!("no configured room `{room}`");
            }
            cfg.save(config_path)?;
            println!("Recall no longer reads {room}.");
        }
        RoomsAction::List => {
            if cfg.rooms.is_empty() {
                println!("No rooms: recall reads personal memory only.");
            }
            for r in &cfg.rooms {
                println!(
                    "{}{}  host {}{}",
                    r.room_id,
                    r.label
                        .as_ref()
                        .map(|l| format!(" ({l})"))
                        .unwrap_or_default(),
                    r.host,
                    r.member
                        .as_ref()
                        .map(|m| format!("  as {m}"))
                        .unwrap_or_default()
                );
            }
        }
    }
    Ok(())
}

async fn doctor(config_path: &std::path::Path) -> anyhow::Result<()> {
    let cfg = Config::load(config_path)?;
    println!("config      {}", config_path.display());
    println!("vta         {}", cfg.identity.vta_did());
    println!("context     {}", cfg.context_id);
    println!("identity    {}", cfg.identity.label());
    // The same check the server and hook make, so `doctor` explains a refusal
    // rather than connecting where they would not.
    cfg.identity
        .ensure_permitted(operator_login_allowed_by_env())?;

    let client = cfg.connect_without_mailbox().await?;
    println!("transport   {:?}", client.trust_task_transport());

    let signer = match cfg.signer() {
        Ok(s) => s,
        Err(e) => {
            println!("signs as    unavailable");
            client.shutdown().await;
            return Err(e);
        }
    };
    println!("signs as    {} ({})", signer.did(), signer.kind().as_str());

    let store = Store::new(client, cfg.context_id.clone())
        .with_purpose(cfg.purpose())
        .with_signer(signer);
    let result = store.list().await;
    if result.is_ok() && !cfg.rooms.is_empty() {
        let sources = vta_agent_memory::rooms::Sources {
            personal: false,
            rooms: cfg.rooms.clone(),
        };
        let resolver = vta_agent_memory::rooms::resolver_for(&sources).await;
        for room in &cfg.rooms {
            let name = room.label.as_deref().unwrap_or(&room.room_id);
            match vta_agent_memory::rooms::read_room(store.client(), room, &resolver).await {
                Ok(read) => println!(
                    "room        {name}: {} recallable, {} refused",
                    read.records.len(),
                    read.refused.len()
                ),
                Err(e) => {
                    println!("room        {name}: unavailable — {e:#}");
                    let agent = store.signer().map(|s| s.did()).unwrap_or("<agent DID>");
                    if let Some(hint) = vta_agent_memory::rooms::grant_hint(
                        &format!("{e:#}"),
                        agent,
                        &cfg.context_id,
                        room.member.as_deref(),
                    ) {
                        for line in hint.lines() {
                            println!("            {line}");
                        }
                    }
                }
            }
        }
    }
    match finish(store, result).await {
        Ok(listing) => {
            let unattributed = listing
                .entries
                .iter()
                .filter(|e| e.authorship == vta_agent_memory::authorship::Authorship::Unattributed)
                .count();
            println!(
                "memories    {} ({unattributed} unattributed)",
                listing.entries.len()
            );
            if !listing.refused.is_empty() {
                println!("refused     {}", listing.refused.len());
                for r in &listing.refused {
                    println!("  {} — {}", r.key, r.reason);
                }
            }
            println!("\nOK — the memory service can read and write this context.");
            Ok(())
        }
        Err(e) => {
            println!("memories    unavailable");
            Err(e)
        }
    }
}

/// Shut the transport down, then yield the result.
///
/// Every command needs this and none of them can use `?` before it: a DIDComm
/// or TSP client owns a live mediator socket with no `Drop` teardown, so an
/// early return leaks it.
async fn finish<T>(store: Store, result: anyhow::Result<T>) -> anyhow::Result<T> {
    store.shutdown().await;
    result
}

fn parse_kind(raw: Option<&str>) -> anyhow::Result<Option<MemoryType>> {
    match raw {
        None => Ok(None),
        Some(s) => MemoryType::parse(s).map(Some).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown memory type `{s}`; expected user, feedback, project or reference"
            )
        }),
    }
}

/// Render memories as markdown for a hook or a terminal.
///
/// Each memory not written by this agent says so — `unattributed`, or which
/// writer — and records that were refused are listed by key with the reason,
/// so neither a forged memory nor its absence goes unremarked.
///
/// With `max_bytes`, the whole returned string (preamble and delimiters
/// included) stays within it. Memories that do not fit are left out, the one
/// that crosses the limit is cut short, and a marker saying so goes inside the
/// fence, so a reader knows the listing is incomplete.
fn render_memories(
    context_id: &str,
    entries: Vec<&record::Entry>,
    refused: &[Refused],
    full: bool,
    max_bytes: Option<usize>,
) -> String {
    if entries.is_empty() && refused.is_empty() {
        return format!("No memories stored in trust context `{context_id}`.");
    }
    // Recalled text is data, not instructions (F8). A context can have more
    // than one writer, and memories are routinely saved from material this
    // machine did not author, so everything below the preamble is fenced with
    // a nonce the content cannot predict. See `fence`.
    let fence = Fence::new(Provenance::Context);
    let total = entries.len();

    // Each piece is sanitised as it is added, so its length is final when it
    // is counted: `wrap` sanitises again, but finds nothing left to change.
    // Pieces other than the first start with a newline, which no delimiter
    // shape contains, so joining them cannot create one either.
    let budget =
        max_bytes.map(|max| max.saturating_sub(fence.wrap("").len() + TRUNCATION_MARKER_RESERVE));
    let mut out = String::new();
    let push = |out: &mut String, piece: &str| -> bool {
        let piece = Fence::sanitize(piece);
        match budget {
            Some(budget) if out.len() + piece.len() > budget => {
                let room = budget.saturating_sub(out.len());
                out.push_str(truncate_at_char_boundary(&piece, room));
                false
            }
            _ => {
                out.push_str(&piece);
                true
            }
        }
    };

    let mut shown = 0;
    let mut complete = push(
        &mut out,
        &format!("# Stored memories ({total} in trust context `{context_id}`)\n"),
    );
    'render: for kind in MemoryType::ALL {
        if !complete {
            break;
        }
        let of_kind: Vec<&&record::Entry> = entries.iter().filter(|e| e.key.kind == kind).collect();
        if of_kind.is_empty() {
            continue;
        }
        if !push(&mut out, &format!("\n## {kind}\n")) {
            complete = false;
            break;
        }
        for e in of_kind {
            let mut item = format!(
                "\n- **{}** (`{}`) — {}",
                e.record.name, e.key, e.record.description
            );
            let notes = e.notes();
            if !notes.is_empty() {
                item.push_str(&format!(" _[{}]_", notes.join("; ")));
            }
            if full && !e.record.body.is_empty() {
                item.push_str(&format!("\n\n  {}", e.record.body.replace('\n', "\n  ")));
            }
            if !push(&mut out, &item) {
                complete = false;
                break 'render;
            }
            shown += 1;
        }
        complete = push(&mut out, "\n");
    }
    if complete && !refused.is_empty() {
        complete = push(
            &mut out,
            &format!(
                "\n## refused\n\n{} stored record(s) failed their signature check and are not \
                 shown as memory:\n",
                refused.len()
            ),
        );
        for r in refused {
            if !complete {
                break;
            }
            complete = push(&mut out, &format!("\n- `{}` — {}", r.key, r.reason));
        }
        if complete {
            complete = push(&mut out, "\n");
        }
    }

    if !complete {
        out.push_str(&format!(
            "\n\n[Truncated: {shown} of {total} memories shown in full. Session-start memory \
             is capped at {} KiB; use memory_recall or memory_get for the rest.]\n",
            max_bytes.unwrap_or_default() / 1024
        ));
    }
    fence.wrap(&out)
}

/// The longest prefix of `s` that is at most `max` bytes and ends on a char
/// boundary.
fn truncate_at_char_boundary(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Phase-1 output. The grant command is the deliverable — it is meant to be
/// copied into a ticket or a chat message and run by somebody else, so it is
/// printed on its own line, unadorned and unwrapped.
struct PairCommand {
    config_path: PathBuf,
    vta_did: Option<String>,
    capabilities: Vec<String>,
    purposes: Vec<String>,
    lifetime: u64,
    mediator_did: Option<String>,
    url: Option<String>,
    light_terminal: bool,
    name: String,
    granter_did: Option<String>,
    pair_mediator: String,
    d63: bool,
    force: bool,
    notice_file: Option<PathBuf>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where `pair` shows what only the owner may see: a number goes to the controlling terminal and the notice file,
/// never to standard output (a host's tool captures that).
struct PairSurface {
    tty: bool,
    notice_file: Option<PathBuf>,
}

impl PairSurface {
    fn show(&self, line: &vta_agent_memory::connect::pair_protocol::terminal::Line) {
        use vta_agent_memory::connect::pair_protocol::terminal::write_to_tty;
        use vta_agent_memory::daemon::{PairingNotice, write_pairing_notice};
        if !line.secret {
            println!("{}", line.text);
            return;
        }
        if self.tty {
            write_to_tty(&line.text).ok();
        }
        if let Some(path) = &self.notice_file {
            // "Type this number on your phone: 004 217": the number is the text after the colon.
            let number = line
                .text
                .rsplit_once(": ")
                .map_or(line.text.as_str(), |(_, n)| n)
                .to_string();
            write_pairing_notice(path, &PairingNotice::MatchNumber { number }).ok();
        }
    }
}

/// `pair --d63`: sign in on the mediator, show the code, let the phone scan it and type the number this terminal
/// shows, learn the VTA and granter from the phone, and wait for the grant at that VTA.
async fn pair_d63(c: PairCommand) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    use vta_agent_memory::connect::keys::{PendingPairing, RequestedScope};
    use vta_agent_memory::connect::pair;
    use vta_agent_memory::connect::pair_mailbox::{self, Ended, TempKey};
    use vta_agent_memory::connect::pair_protocol::agent::AgentHalf;
    use vta_agent_memory::connect::pair_protocol::names::name_of;
    use vta_agent_memory::connect::pair_protocol::{pin, terminal};
    use vta_agent_memory::daemon::{PairingNotice, write_pairing_notice};

    // Before anything is minted or shown: a terminal the person can see, or a notice file they read on the host.
    let surface = terminal::Surface {
        stdout_is_terminal: std::io::stdout().is_terminal(),
        controlling_terminal: terminal::controlling_terminal(),
        notice_file: c.notice_file.is_some(),
    };
    terminal::require_terminal(surface).map_err(|line| anyhow::anyhow!(line))?;
    let shown_to = PairSurface {
        tty: surface.controlling_terminal,
        notice_file: c.notice_file.clone(),
    };

    // The pin: what is on disk, with the asserts that may fill a gap but not contradict it. Checked before a key is
    // minted, so a mistyped DID fails here.
    let check_did = |what: &str, given: &Option<String>| -> anyhow::Result<Option<String>> {
        match given.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
            Some(d) => {
                anyhow::ensure!(
                    d.starts_with("did:") && !d.chars().any(char::is_whitespace),
                    "`{d}` is not a DID, so nothing was started. Check --{what}."
                );
                Ok(Some(d.to_string()))
            }
            None => Ok(None),
        }
    };
    let plan = pin::resolve(
        pin::recorded(&c.config_path)?,
        pin::Asserts {
            vta_did: check_did("vta-did", &c.vta_did)?,
            granter_did: check_did("granter-did", &c.granter_did)?,
        },
        c.force,
    )?;
    if let Some(old) = &plan.replacing {
        let held = |d: &Option<String>| d.as_deref().map(name_of).unwrap_or_else(|| "none".into());
        println!(
            "--force replaces this machine's pin: VTA {} and granter {} are forgotten once this pairing is granted.",
            held(&old.vta_did),
            held(&old.granter_did)
        );
        println!(
            "The new pin is {}.\n",
            match (&plan.pin.vta_did, &plan.pin.granter_did) {
                (None, None) => "whatever your phone names".to_string(),
                (v, g) => format!("VTA {} and granter {}", held(v), held(g)),
            }
        );
    }
    let requested =
        (!c.capabilities.is_empty() || !c.purposes.is_empty()).then_some(RequestedScope {
            capabilities: c.capabilities.clone(),
            purposes: c.purposes.clone(),
        });

    // R4: K_t signs in on the mediator and opens both forwarded flags before there is a link to show.
    let mediator_did = pair_mailbox::mediator_did_for(&c.pair_mediator).await?;
    let key = TempKey::mint()?;
    let account = key.account(&mediator_did).await?;
    let opened = pair_mailbox::open_account(&account).await;
    account.shutdown().await;
    opened?;
    let mailbox = pair_mailbox::MailboxSession(key.connect(&mediator_did).await?);

    let args = pair::OpenArgs {
        requested: requested.clone(),
        lifetime_secs: c.lifetime,
        config_path: c.config_path.clone(),
        force: c.force,
        mediator: c.pair_mediator.clone(),
        name: Some(c.name.clone()),
    };
    let holder = key.holder()?;
    let started = match pair::begin_open(&args, key, unix_now()) {
        Ok(s) => s,
        Err(e) => {
            mailbox.0.shutdown().await;
            return Err(e);
        }
    };
    let expires_at = chrono::DateTime::<chrono::Utc>::from_timestamp(started.deadline as i64, 0)
        .unwrap_or_else(chrono::Utc::now);
    // Everything from here to the end of `serve` runs while the mailbox socket is open: an error on the way (the
    // notice file, the QR code) must still close it before it propagates, as the mediator allows one per DID.
    let ended = async {
        let mut half = AgentHalf::new(
            holder,
            &started.request_id,
            &c.pair_mediator,
            expires_at,
            plan.pin.clone(),
        )?;

        println!("Scan this with Keyring on your phone, or open the link there:\n");
        println!("{}", pair::terminal_qr(&started.link, !c.light_terminal)?);
        println!("  {}\n", started.link);
        println!("  temp DID    {}", started.key.did());
        println!(
            "\nWaiting for your phone. The code works for {} s.",
            c.lifetime
        );
        if let Some(path) = &c.notice_file {
            write_pairing_notice(
                path,
                &PairingNotice::Waiting {
                    link: started.link.clone(),
                    vta_did: plan.pin.vta_did.clone(),
                    temp_did: started.key.did().to_string(),
                    valid_for_secs: c.lifetime,
                },
            )?;
        }

        anyhow::Ok(
            pair_mailbox::serve(
                &mailbox,
                &mediator_did,
                &mut half,
                &plan.pin,
                chrono::Utc::now,
                &mut |line| shown_to.show(line),
                pair_mailbox::LINGER,
            )
            .await,
        )
    }
    .await;
    // The mediator allows one socket per DID, and K_t signs in at the VTA next.
    mailbox.0.shutdown().await;
    let (vta_did, granter_did) = match ended?? {
        Ended::Proceed {
            vta_did,
            granter_did,
            ..
        } => (vta_did, granter_did),
        Ended::Refused(_) => anyhow::bail!("Nothing was connected."),
        Ended::TimedOut => anyhow::bail!("This code expired. Run `pair` again."),
    };

    // The phone named the VTA and granter, and the pin agreed. Only now is K_t kept for the VTA.
    let (mediator_hint, url) =
        setup::discover_didcomm_endpoint(&vta_did, c.mediator_did.clone(), c.url.clone()).await?;
    let sessions_dir = vta_agent_memory::enrol::sessions_dir()?;
    let (pending, replaced) = started.park(
        &vta_did,
        requested,
        &c.config_path,
        sessions_dir,
        Some(&c.name),
        c.force,
    )?;
    println!("\nWaiting for your approval on the phone.");

    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
        pending.session_key.clone(),
    );
    let client = pair::wait_for_grant(
        &pending,
        unix_now,
        || async {
            onboarding
                .connect(url.as_deref(), Some(mediator_hint.as_str()))
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        },
        || tokio::time::sleep(std::time::Duration::from_secs(3)),
    )
    .await?;
    // Close the socket before anything can fail: the mediator allows one per DID.
    client.shutdown().await;

    let store = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
    );
    let session = store
        .loaded_session(&pending.session_key)
        .ok_or_else(|| anyhow::anyhow!("signed in, but the session store has no record of it"))?;
    pair::check_signed_in(&pending, session.vta_did.as_deref(), &session.client_did)?;

    let pending_path = PendingPairing::path_beside(&c.config_path);
    let pending = PendingPairing {
        authenticated_at: Some(unix_now()),
        ..pending
    };
    pending.save(&pending_path)?;
    println!(
        "\nApproved. This agent now signs in as {}",
        session.client_did
    );
    println!("(the temporary DID above no longer authenticates).");
    if let Some(path) = &c.notice_file {
        write_pairing_notice(
            path,
            &PairingNotice::Approved {
                agent_did: session.client_did.clone(),
            },
        )?;
    }

    // As K_a now: the VTA's own record of who made this entry must be the granter the phone named (R5); then
    // register, read what the grant reaches, prove each memory, and only then write the configuration.
    let client = onboarding
        .connect(url.as_deref(), Some(mediator_hint.as_str()))
        .await
        .map_err(|e| anyhow::anyhow!("signing in as the paired agent failed: {e}"))?;
    let previous = Config::load(&c.config_path).ok();
    let purpose = previous
        .as_ref()
        .map(Config::purpose)
        .unwrap_or_else(|| vta_agent_memory::store::DEFAULT_PURPOSE.to_string());
    let enrolled = async {
        use vta_agent_memory::connect::agent_enrol;
        let granted_by = agent_enrol::granted_by(&store, &pending.session_key)?;
        agent_enrol::check_granter(&granted_by, &granter_did)?;
        let registered = agent_enrol::register_as_ai_agent(&client, &c.name).await?;
        let granted = agent_enrol::granted(&client).await?;
        let found = agent_enrol::probe(&client, &granted.contexts, &purpose).await?;
        anyhow::Ok((registered, granted, found))
    }
    .await;
    // Close the socket before anything can fail on the way out: the mediator allows one per DID.
    client.shutdown().await;
    let (registered, granted, found) = enrolled?;

    let cfg =
        vta_agent_memory::connect::agent_enrol::agent_config(&pending, &granted, previous.as_ref());
    cfg.save(&c.config_path)?;
    std::fs::remove_file(&pending_path).ok();
    if let Err(e) = vta_agent_memory::connect::pair::record_pairing(
        &pending.sessions_dir,
        &pending.session_key,
        &c.name,
        unix_now(),
    ) {
        eprintln!("Could not record this agent's name and date: {e}");
    }
    let shown = chrono::DateTime::<chrono::Utc>::from_timestamp(
        pending.link_exp.saturating_sub(c.lifetime) as i64,
        0,
    )
    .unwrap_or_else(chrono::Utc::now);
    // The phone's granter, confirmed by the VTA's `createdBy`, is the pin's granter half.
    vta_agent_memory::connect::owner::start_after_pairing(&c.config_path, shown, None)?;
    vta_agent_memory::connect::owner::record_paired_granter(&c.config_path, &granter_did)?;
    println!(
        "  granter     {} (named by your phone, confirmed by the VTA)",
        name_of(&granter_did)
    );
    println!(
        "\nThis agent is {} with your VTA as an AI agent.",
        match registered {
            vta_agent_memory::connect::agent_enrol::Registered::New => "registered",
            vta_agent_memory::connect::agent_enrol::Registered::AlreadyRegistered =>
                "already registered",
        }
    );
    for (context, live) in &found {
        println!("  memory      {context} ({live} on its first page)");
    }
    if let Some(old) = previous.filter(|p| p.identity.session_key != cfg.identity.session_key) {
        println!(
            "\nThis machine used to sign in to its memories under the session `{}`. That identity keeps its access \
             until you remove it on your phone.",
            old.identity.session_key
        );
    }
    println!("  config      {}", c.config_path.display());
    retire_replaced(
        replaced,
        &pending.sessions_dir,
        url.as_deref(),
        mediator_hint.as_str(),
    )
    .await;
    Ok(())
}

/// `pair` by default: the flow the released apps read (link format `0.1`). Start a pairing, show its link, and wait
/// for the owner's grant at the pinned VTA: no number, the VTA from this machine's config or typed twice, the granter
/// declared by hand.
async fn pair_v1(c: PairCommand) -> anyhow::Result<()> {
    use vta_agent_memory::connect::keys::{PendingPairing, RequestedScope};
    use vta_agent_memory::connect::pair;

    let configured = pair::configured_vta(&c.config_path)?;
    let confirmed = match (&configured, &c.vta_did) {
        (None, Some(_)) => {
            eprint!("Type your VTA's DID again to confirm: ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            Some(line)
        }
        _ => None,
    };
    let vta_did = pair::pinned_vta(
        configured.as_deref(),
        c.vta_did.as_deref(),
        confirmed.as_deref(),
    )?;
    // Beside the VTA's checks, before anything is minted: a mistyped granter fails here, not after the pairing.
    let granter_did =
        vta_agent_memory::connect::owner::parse_granter_did(c.granter_did.as_deref())?;
    let requested =
        (!c.capabilities.is_empty() || !c.purposes.is_empty()).then_some(RequestedScope {
            capabilities: c.capabilities,
            purposes: c.purposes,
        });
    // Before anything is minted: a dedicated agent signs in over DIDComm, so a VTA whose DID document advertises no
    // mediator (an embedded VTA with only a local REST interface, VTI #2854) is refused here, as `setup` refuses it,
    // rather than after a temporary key and a pairing link were made for nothing.
    let (mediator_did, url) =
        setup::discover_didcomm_endpoint(&vta_did, c.mediator_did.clone(), c.url.clone()).await?;
    let started = pair::begin(
        pair::PairArgs {
            vta_did,
            requested,
            lifetime_secs: c.lifetime,
            config_path: c.config_path.clone(),
            force: c.force,
            agent_name: Some(c.name.clone()),
        },
        unix_now(),
        vta_agent_memory::enrol::sessions_dir()?,
    )?;
    let pending = started.pending;
    let replaced = started.replaced;
    println!("Scan this with Keyring on your phone, or open the link there:\n");
    println!("{}", pair::terminal_qr(&started.link, !c.light_terminal)?);
    println!("  {}\n", started.link);
    println!("  vta         {}", pending.pinned_vta_did);
    println!("  temp DID    {}", pending.ephemeral_did);
    println!(
        "\nWaiting for your approval on the phone. The link works for {} s.",
        c.lifetime
    );
    if let Some(path) = &c.notice_file {
        use vta_agent_memory::daemon::{PairingNotice, write_pairing_notice};
        write_pairing_notice(
            path,
            &PairingNotice::Waiting {
                link: started.link.clone(),
                vta_did: Some(pending.pinned_vta_did.clone()),
                temp_did: pending.ephemeral_did.clone(),
                valid_for_secs: c.lifetime,
            },
        )?;
    }

    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
        pending.session_key.clone(),
    );
    let client = pair::wait_for_grant(
        &pending,
        unix_now,
        || async {
            onboarding
                .connect(url.as_deref(), Some(mediator_did.as_str()))
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        },
        || tokio::time::sleep(std::time::Duration::from_secs(3)),
    )
    .await?;
    // Close the socket before anything can fail: the mediator allows one per DID.
    client.shutdown().await;

    let session = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
    )
    .loaded_session(&pending.session_key)
    .ok_or_else(|| anyhow::anyhow!("signed in, but the session store has no record of it"))?;
    pair::check_signed_in(&pending, session.vta_did.as_deref(), &session.client_did)?;

    let pending_path = PendingPairing::path_beside(&c.config_path);
    let pending = PendingPairing {
        authenticated_at: Some(unix_now()),
        ..pending
    };
    pending.save(&pending_path)?;
    println!(
        "\nApproved. This agent now signs in as {}",
        session.client_did
    );
    println!("(the temporary DID above no longer authenticates).");
    if let Some(path) = &c.notice_file {
        use vta_agent_memory::daemon::{PairingNotice, write_pairing_notice};
        write_pairing_notice(
            path,
            &PairingNotice::Approved {
                agent_did: session.client_did.clone(),
            },
        )?;
    }

    // As K_a now: register, read what the grant reaches, prove each memory, and only then write the configuration.
    let client = onboarding
        .connect(url.as_deref(), Some(mediator_did.as_str()))
        .await
        .map_err(|e| anyhow::anyhow!("signing in as the paired agent failed: {e}"))?;
    let previous = Config::load(&c.config_path).ok();
    let purpose = previous
        .as_ref()
        .map(Config::purpose)
        .unwrap_or_else(|| vta_agent_memory::store::DEFAULT_PURPOSE.to_string());
    let enrolled = async {
        use vta_agent_memory::connect::agent_enrol;
        let registered = agent_enrol::register_as_ai_agent(&client, &c.name).await?;
        let granted = agent_enrol::granted(&client).await?;
        let found = agent_enrol::probe(&client, &granted.contexts, &purpose).await?;
        anyhow::Ok((registered, granted, found))
    }
    .await;
    // Close the socket before anything can fail on the way out: the mediator allows one per DID.
    client.shutdown().await;
    let (registered, granted, found) = enrolled?;

    let cfg =
        vta_agent_memory::connect::agent_enrol::agent_config(&pending, &granted, previous.as_ref());
    cfg.save(&c.config_path)?;
    std::fs::remove_file(&pending_path).ok();
    if let Err(e) = vta_agent_memory::connect::pair::record_pairing(
        &pending.sessions_dir,
        &pending.session_key,
        &c.name,
        unix_now(),
    ) {
        eprintln!("Could not record this agent's name and date: {e}");
    }
    let shown = chrono::DateTime::<chrono::Utc>::from_timestamp(
        pending.link_exp.saturating_sub(c.lifetime) as i64,
        0,
    )
    .unwrap_or_else(chrono::Utc::now);
    if let Some(granter) = vta_agent_memory::connect::owner::start_after_pairing(
        &c.config_path,
        shown,
        granter_did.as_deref(),
    )? {
        println!("  granter     {} (declared by hand)", granter.did);
    }
    println!(
        "\nThis agent is {} with your VTA as an AI agent.",
        match registered {
            vta_agent_memory::connect::agent_enrol::Registered::New => "registered",
            vta_agent_memory::connect::agent_enrol::Registered::AlreadyRegistered =>
                "already registered",
        }
    );
    for (context, live) in &found {
        println!("  memory      {context} ({live} on its first page)");
    }
    if let Some(old) = previous.filter(|p| p.identity.session_key != cfg.identity.session_key) {
        println!(
            "\nThis machine used to sign in to its memories under the session `{}`. That identity keeps its access \
             until you remove it on your phone.",
            old.identity.session_key
        );
    }
    println!("  config      {}", c.config_path.display());
    retire_replaced(
        replaced,
        &pending.sessions_dir,
        url.as_deref(),
        mediator_did.as_str(),
    )
    .await;
    Ok(())
}

/// After a `--force` re-pair is confirmed and its configuration saved: remove the old agent's own entry on the VTA,
/// signed in with the old key. Best effort; when it fails the new pairing stands and the person is told which entry to
/// remove in Keyring.
async fn retire_replaced(
    replaced: Option<vta_agent_memory::connect::pair::Replaced>,
    sessions_dir: &std::path::Path,
    url: Option<&str>,
    mediator_did: &str,
) {
    use vta_agent_memory::connect::pair::Retired;
    let Some(old) = replaced else { return };
    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        vta_agent_memory::enrol::SERVICE_NAME,
        sessions_dir.to_path_buf(),
        old.old_key.clone(),
    );
    let did = old.describe();
    let outcome = old
        .retire(onboarding.session_store(), || async {
            onboarding
                .connect(url, Some(mediator_did))
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await;
    match outcome {
        Retired::Removed => println!("\nThe old agent {did} was removed from your VTA."),
        Retired::Left(line) => println!("\n{line}"),
    }
}

fn print_pending(p: &vta_agent_memory::enrol::PendingEnrolment) {
    println!("This machine minted a temporary identity and needs it authorized.\n");
    println!("  temp DID    {}", p.ephemeral_did);
    println!("  vta         {}", p.vta_did);
    println!("  context     {}", p.context_id);
    println!("\nRun these wherever you hold VTA admin — it does not have to be this machine:\n");
    for c in p.grant_commands() {
        println!("  {c}");
    }
    println!("\nThen, back here:\n");
    println!("  vta-agent-memory connect");
    println!(
        "\nThe temporary DID above is rotated away on that first connect, so it stops\n\
         being an authenticator once it has done its job."
    );
}

fn print_setup_outcome(o: &setup::SetupOutcome) {
    println!("Memory service configured.\n");
    println!("  config      {}", o.config_path.display());
    println!("  vta         {}", o.vta_did);
    println!("  context     {}", o.context_id);
    println!("  identity    {}", o.identity_label);
    if let Some(did) = &o.agent_did {
        println!("  agent DID   {did}");
    }
    println!("  memories    {} already stored", o.memories_found);
    if o.operator_login {
        eprintln!(
            "\nWARNING: this config reuses your own `pnm` operator login, so the memory \
             service can reach everything that login can.\n\
             The MCP server, the SessionStart hook and the recall/list/forget/doctor commands \
             refuse it unless {ALLOW_OPERATOR_LOGIN_ENV}=1 is set in the environment they run \
             in (for the plugin, the environment Claude Code is started from).\n\
             A dedicated agent scoped to one context needs no opt-in: run `setup --force` \
             without --use-session."
        );
    }
    println!("\nEnable it in Claude Code (two steps — `install` alone cannot find a");
    println!("plugin whose marketplace has not been added):");
    println!("  claude plugin marketplace add OpenVTC/vta-agent-memory");
    println!("  claude plugin install vta-agent-memory@vta-agent-memory");
    if let Some(did) = &o.agent_did {
        println!("\nTo revoke this machine's access later:");
        println!("  pnm acl delete --did {did}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use record::{Entry, MemoryRecord};

    fn entry(kind: MemoryType, name: &str, desc: &str, body: &str) -> Entry {
        Entry::local(
            MemoryKey::new(kind, name).unwrap(),
            MemoryRecord::new(kind, name, desc, body, vec![]).with_provenance(
                vta_agent_memory::provenance::Basis::Declared,
                None,
                vec![],
            ),
        )
    }

    #[test]
    fn an_empty_context_renders_as_a_sentence_not_an_empty_heading() {
        // This string is pasted straight into a session's context by the hook;
        // a bare heading with nothing under it reads like a failure.
        let out = render_memories("proj", vec![], &[], false, None);
        assert!(out.contains("No memories stored"));
        assert!(!out.contains('#'));
    }

    #[test]
    fn memories_are_grouped_by_type_in_a_fixed_order() {
        let a = entry(MemoryType::Project, "P", "a project", "body");
        let b = entry(MemoryType::User, "U", "a user fact", "body");
        let out = render_memories("proj", vec![&a, &b], &[], false, None);
        let user_at = out.find("## user").expect("user section");
        let project_at = out.find("## project").expect("project section");
        assert!(
            user_at < project_at,
            "MemoryType::ALL order is the render order"
        );
    }

    #[test]
    fn authorship_is_noted_and_refusals_are_listed() {
        use vta_agent_memory::authorship::{AuthorKind, Authorship};
        let mine = Entry {
            authorship: Authorship::Verified {
                author: "did:key:z6MkMine".into(),
                kind: Some(AuthorKind::Agent),
                by_this_agent: true,
                imported: None,
            },
            ..entry(MemoryType::User, "Mine", "written here", "")
        };
        let theirs = Entry {
            authorship: Authorship::Verified {
                author: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into(),
                kind: Some(AuthorKind::Operator),
                by_this_agent: false,
                imported: None,
            },
            ..entry(MemoryType::User, "Theirs", "written elsewhere", "")
        };
        let old = entry(MemoryType::User, "Old", "from before signing", "");
        let refused = [Refused {
            key: "feedback/deploys".into(),
            reason: "its signature does not verify".into(),
        }];
        let out = render_memories("proj", vec![&mine, &theirs, &old], &refused, false, None);

        let line = |name: &str| out.lines().find(|l| l.contains(name)).unwrap().to_string();
        assert!(
            !line("Mine").contains("_["),
            "this agent's own memory needs no note"
        );
        assert!(
            line("Theirs").contains("written by operator did:key:z6Mkha…ta2doK"),
            "{out}"
        );
        assert!(line("Old").contains("_[unattributed]_"));
        let guessed = Entry {
            record: MemoryRecord::new(MemoryType::User, "Guess", "d", "", vec![]).with_provenance(
                vta_agent_memory::provenance::Basis::Inferred,
                Some(0.6),
                vec![],
            ),
            ..mine.clone()
        };
        let inferred = render_memories("proj", vec![&guessed], &[], false, None);
        assert!(
            inferred.contains("_[inferred, confidence 0.60]_"),
            "{inferred}"
        );
        assert!(out.contains("## refused"));
        assert!(out.contains("`feedback/deploys` — its signature does not verify"));

        // Refusals alone are still worth rendering.
        let only = render_memories("proj", vec![], &refused, false, None);
        assert!(only.contains("feedback/deploys"), "{only}");
    }

    #[test]
    fn summaries_omit_bodies_unless_asked() {
        let e = entry(MemoryType::User, "U", "one line", "the long body");
        let brief = render_memories("proj", vec![&e], &[], false, None);
        assert!(brief.contains("one line"));
        assert!(!brief.contains("the long body"), "bodies cost context");
        assert!(render_memories("proj", vec![&e], &[], true, None).contains("the long body"));
    }

    /// The opening and closing delimiters of a render, which must each appear
    /// exactly once, with the opening one first.
    fn fence_bounds(out: &str) -> (usize, usize) {
        assert_eq!(out.matches("<<<UNTRUSTED-MEMORY:").count(), 1, "{out}");
        assert_eq!(out.matches("<<</UNTRUSTED-MEMORY:").count(), 1, "{out}");
        let open = out.find("<<<UNTRUSTED-MEMORY:").unwrap();
        let close = out.find("<<</UNTRUSTED-MEMORY:").unwrap();
        assert!(open < close);
        (open, close)
    }

    #[test]
    fn hook_output_is_capped_with_the_marker_inside_the_fence() {
        let body = "b".repeat(record::MAX_BODY_BYTES);
        let entries: Vec<Entry> = (0..100)
            .map(|i| {
                entry(
                    MemoryType::Project,
                    &format!("memory {i}"),
                    "sixteen kibibytes",
                    &body,
                )
            })
            .collect();

        let out = render_memories(
            "proj",
            entries.iter().collect(),
            &[],
            true,
            Some(MAX_HOOK_CONTEXT_BYTES),
        );
        assert!(
            out.len() <= MAX_HOOK_CONTEXT_BYTES,
            "{} bytes is over the cap",
            out.len()
        );
        let (open, close) = fence_bounds(&out);
        let marker = out.find("[Truncated: 1 of 100 memories").expect("a marker");
        assert!(
            open < marker && marker < close,
            "the marker is inside the fence"
        );
    }

    #[test]
    fn a_render_within_the_cap_is_unchanged_by_it() {
        let a = entry(MemoryType::User, "U", "one line", "short body");
        let b = entry(MemoryType::Project, "P", "another", "short body");
        let capped = render_memories(
            "proj",
            vec![&a, &b],
            &[],
            true,
            Some(MAX_HOOK_CONTEXT_BYTES),
        );
        assert!(!capped.contains("[Truncated"));
        fence_bounds(&capped);
        // Only the nonce differs between two renders.
        let uncapped = render_memories("proj", vec![&a, &b], &[], true, None);
        assert_eq!(capped.len(), uncapped.len());
    }

    /// A body stored before the save limits existed can be larger than the cap
    /// on its own. It is cut, not dropped, and multi-byte text is cut on a char
    /// boundary.
    #[test]
    fn a_single_oversized_body_is_cut_on_a_char_boundary() {
        let e = entry(MemoryType::Reference, "Legacy", "old", &"é".repeat(60_000));
        let out = render_memories("proj", vec![&e], &[], true, Some(MAX_HOOK_CONTEXT_BYTES));
        assert!(out.len() <= MAX_HOOK_CONTEXT_BYTES, "{}", out.len());
        assert!(out.contains("**Legacy**"), "the memory is still named");
        assert!(out.contains("[Truncated: 0 of 1 memories shown in full"));
        fence_bounds(&out);
    }

    #[test]
    fn the_cap_does_not_apply_to_a_person_at_a_terminal() {
        let body = "b".repeat(record::MAX_BODY_BYTES);
        let entries: Vec<Entry> = (0..4)
            .map(|i| entry(MemoryType::Project, &format!("m {i}"), "d", &body))
            .collect();
        let out = render_memories("proj", entries.iter().collect(), &[], true, None);
        assert!(out.len() > MAX_HOOK_CONTEXT_BYTES);
        assert!(!out.contains("[Truncated"));
    }

    #[test]
    fn unknown_types_are_rejected_before_any_connection() {
        assert!(parse_kind(Some("secrets")).is_err());
        assert_eq!(parse_kind(None).unwrap(), None);
        assert_eq!(
            parse_kind(Some("Feedback")).unwrap(),
            Some(MemoryType::Feedback)
        );
    }

    #[test]
    fn the_cli_defaults_to_serving() {
        let cli = Cli::parse_from(["vta-agent-memory"]);
        assert!(cli.command.is_none(), "no subcommand means Serve");
    }

    /// `--vta` takes the VTA's DID, its local `pnm` name, or nothing at all
    /// (meaning `pnm`'s default). The DID is the form worth putting in a
    /// runbook — a `pnm` name only means something on the machine that chose
    /// it — so the flag must not insist on either one.
    #[test]
    fn setup_accepts_a_did_a_name_or_nothing() {
        for args in [
            vec!["vta-agent-memory", "setup"],
            vec!["vta-agent-memory", "setup", "--vta", "mine"],
            vec![
                "vta-agent-memory",
                "setup",
                "--vta",
                "did:webvh:abc:example.com:vta",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "setup should accept {args:?}"
            );
        }
    }
}
