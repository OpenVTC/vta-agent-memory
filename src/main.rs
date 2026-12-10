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

/// The longest key `render_credentials` prints, in characters.
const MAX_CREDENTIAL_KEY_CHARS: usize = 200;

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
        /// pushed; the host polls the `inbox` tool for the owner's messages and answers with `reply`. With `--room`
        /// (a headless room turn): the room inbox moves only when `room_inbox` reads it.
        #[arg(long)]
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
    /// replies never see the owner's memories. Arguments after `--` go to Claude Code as they are. Optional: `serve`
    /// answers room mentions in the background with the same isolation, and starts none while this session runs.
    ///
    /// It signs in on its own: it has a Claude Code configuration folder of its own, so its first run asks you to log
    /// in, and a sign-in held in your environment (an ANTHROPIC_* key or an OAuth token variable) is not passed to it,
    /// unless you pass `--share-login`.
    RoomSession {
        /// Print the command and write the room server's configuration, without starting Claude Code.
        #[arg(long)]
        print: bool,
        /// Sign the room session in with your own Claude credential instead of a second login: passes
        /// CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`) or ANTHROPIC_API_KEY from this shell, and nothing else of
        /// your Claude Code setup. Its use is then billed to that account. The token is never printed. The choice is
        /// remembered for the background room turns (it holds no credential) until `--no-share-login`.
        #[arg(long, conflicts_with = "no_share_login")]
        share_login: bool,
        /// Stop sharing your sign-in: the background room turns use the room session's own login again.
        #[arg(long)]
        no_share_login: bool,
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
        /// Add the `context_query` tool's part (a build with feature `hcp`).
        #[cfg(feature = "hcp")]
        #[arg(long)]
        hcp: bool,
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

    /// The HCP Context Client: ask your VTA, through your phone, to let this agent read part of your context, then
    /// query it. One process at a time connects as the HCP identity.
    #[cfg(feature = "hcp")]
    Hcp {
        #[command(subcommand)]
        action: HcpAction,
    },
}

#[cfg(feature = "hcp")]
#[derive(Subcommand, Debug)]
enum HcpAction {
    /// Connect, show the link to approve on your phone, then answer questions read one per line on stdin (one JSON
    /// line each on stdout) until end of input, `quit`, or you revoke the grant.
    Connect {
        #[command(flatten)]
        args: HcpConnectArgs,
    },
    /// Connect, show the link to approve on your phone, answer these questions (one JSON line each), then stop.
    Ask {
        #[command(flatten)]
        args: HcpConnectArgs,
        /// The questions, in order.
        #[arg(required = true)]
        questions: Vec<String>,
    },
    /// The HCP client's state on this machine, from its files alone (nothing is contacted).
    Status {
        /// The VTA, if not this machine's configured one.
        #[arg(long, value_name = "DID")]
        vta_did: Option<String>,
    },
    /// Print the HCP events not yet shown (link shown, holds, grants, revocations), one JSON line each, and keep
    /// printing new ones. Never connects.
    Follow {
        /// Print what is pending and stop.
        #[arg(long)]
        once: bool,
    },
}

#[cfg(feature = "hcp")]
#[derive(clap::Args, Debug)]
struct HcpConnectArgs {
    /// The VTA to ask (default: this machine's configured VTA).
    #[arg(long, value_name = "DID", conflicts_with_all = ["await_vta", "await_fetch"])]
    vta_did: Option<String>,
    /// One scan: do not name a VTA. Show one code; your phone says which VTA to ask, and the request goes to it. Gives
    /// up when the code expires (10 minutes at most). Exit status 3 when your phone said no, 4 when no answer came in
    /// time. Only for `connect`.
    #[arg(long, conflicts_with = "await_fetch")]
    await_vta: bool,
    /// One scan, the VTA fetching: do not name a VTA. Show one code naming this agent; your phone asks your VTA to
    /// fetch the request from this agent, and the grant is pushed here once you approve. Gives up when the code
    /// expires (10 minutes at most) with exit status 4. Only for `connect`. Needs a VTA with hcp/grants/fetch-request
    /// and a Keyring that reads the code (`/vti/flow/hcp-fetch/0.1`).
    #[arg(long)]
    await_fetch: bool,
    /// Keep the HCP identity's key in this folder (made private to you if missing), so the same key is used on every
    /// run that names the same folder: a site that wants to be recognised when it returns. With a VTA named (`--vta-did`
    /// or the configured one) one key is kept per VTA. With `--await-vta` the code carries the key before your phone has
    /// said which VTA to ask, so the folder keeps one key for the code: give each returning visitor a folder of their own
    /// to keep one key per person. Once the phone names its VTA, that key is kept for the VTA too, so a later run naming
    /// it (`--vta-did`, asking to read again) is the same site, not a new one. Not for `--await-fetch`, which always makes a one-time address. Without this flag
    /// nothing changes.
    #[arg(long, value_name = "DIR", conflicts_with = "await_fetch")]
    identity_store: Option<std::path::PathBuf>,
    /// The site name your phone shows with the code of `--await-vta` or `--await-fetch`.
    #[arg(long, value_name = "NAME", default_value = "AI agent")]
    label: String,
    /// The mediator the HCP identity connects through (default: the one the VTA's DID document names).
    #[arg(long, value_name = "DID")]
    mediator_did: Option<String>,
    /// A category to ask to read; repeat for more.
    #[arg(long = "category", value_name = "SLUG", default_value = vta_agent_memory::cli_hcp::DEFAULT_CATEGORY)]
    categories: Vec<String>,
    /// The purpose, as its IRI.
    #[arg(long, value_name = "IRI", default_value = vta_agent_memory::cli_hcp::DEFAULT_PURPOSE)]
    purpose: String,
    /// The words your phone shows for the purpose.
    #[arg(long, default_value = vta_agent_memory::cli_hcp::DEFAULT_PURPOSE_DESCRIPTION)]
    purpose_description: String,
    /// How long to ask for, in seconds (60 to 86400; the VTA's default when absent). Never persistent.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u32).range(60..=86400))]
    expires_in: Option<u32>,
    /// Draw the QR code for a light terminal.
    #[arg(long)]
    light_terminal: bool,
    /// Print the link without a QR code.
    #[arg(long)]
    no_qr: bool,
    /// The link is for a website's page, not your own terminal: add the site marker (`_c=site`) so the phone can
    /// show website wording. Also works with `--await-vta` (the code gets the marker). Use it only with a Keyring that reads the marker.
    #[arg(long)]
    from_site: bool,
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
        Command::Serve {
            room: true,
            no_channel,
        } => serve_room(&config_path, !no_channel).await,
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
            // The provider and model the operator named: the agent's own statement of what it runs on.
            let host_claim = provider.as_deref().and_then(|name| {
                let name = vta_agent_memory::provider::by_name(name).ok()?.name;
                vta_agent_memory::connect::host::HostClaim::new(name, model.as_deref())
            });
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
            daemon(&config_path, turn, input, memory, host_claim).await
        }
        Command::RoomSession {
            print,
            share_login,
            no_share_login,
            claude_args,
        } => room_session(
            &config_path,
            print,
            share_login,
            no_share_login,
            &claude_args,
        ),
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
        Command::Instructions {
            inbox,
            channel,
            #[cfg(feature = "hcp")]
            hcp,
        } => {
            use vta_agent_memory::server::{Delivery, instructions_text};
            let delivery = match (inbox, channel) {
                (true, _) => Some(Delivery::Inbox),
                (_, true) => Some(Delivery::Channel),
                _ => None,
            };
            #[cfg(not(feature = "hcp"))]
            let hcp = false;
            println!("{}", instructions_text(delivery, hcp));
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
        #[cfg(feature = "hcp")]
        Command::Hcp { action } => hcp(&config_path, action).await,
    }
}

/// `hcp …`: see [`vta_agent_memory::cli_hcp`].
#[cfg(feature = "hcp")]
async fn hcp(config_path: &std::path::Path, action: HcpAction) -> anyhow::Result<()> {
    use vta_agent_memory::cli_hcp;
    use vta_agent_memory::connect::hcp::events::HcpPaths;
    match action {
        HcpAction::Status { vta_did } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&cli_hcp::status(config_path, vta_did.as_deref()))?
            );
            Ok(())
        }
        HcpAction::Follow { once } => {
            let paths = HcpPaths::beside(config_path);
            let mut out = std::io::stdout().lock();
            if once {
                cli_hcp::print_pending(&paths, &mut out).map(|_| ())
            } else {
                cli_hcp::follow(&paths, &mut out, || false).await
            }
        }
        HcpAction::Connect { args } => hcp_owner(config_path, args, None).await,
        HcpAction::Ask { args, questions } => {
            anyhow::ensure!(!args.await_vta, "`--await-vta` is for `hcp connect`");
            anyhow::ensure!(!args.await_fetch, "`--await-fetch` is for `hcp connect`");
            hcp_owner(config_path, args, Some(questions)).await
        }
    }
}

/// `hcp connect` and `hcp ask`: own the HCP identity's socket, pair, then answer. The person reads the pairing on
/// stderr; stdout carries only the answers, one JSON line each.
#[cfg(feature = "hcp")]
async fn hcp_owner(
    config_path: &std::path::Path,
    args: HcpConnectArgs,
    questions: Option<Vec<String>>,
) -> anyhow::Result<()> {
    use vta_agent_memory::cli_hcp::{self, Ask, Paired, Qr, owner};
    let mut talk = std::io::stderr();
    let qr = match (args.no_qr, args.light_terminal) {
        (true, _) => Qr::None,
        (false, true) => Qr::Light,
        (false, false) => Qr::Dark,
    };
    // One scan: the phone names the VTA first, and the request goes on the thread the code named.
    let mut vta_did = args.vta_did;
    let mut identity = None;
    let mut thread_id = None;
    // Held to the end of the run: one process at a time shows and uses a kept one-scan identity.
    let mut _await_lock = None;
    if args.await_vta {
        let (vta, id, thread, lock) = hcp_await_vta(
            config_path,
            args.mediator_did.as_deref(),
            args.identity_store.as_deref(),
            &args.label,
            if args.from_site {
                vta_agent_memory::connect::hcp::link::LinkOrigin::Site
            } else {
                Default::default()
            },
            qr,
            &mut talk,
        )
        .await?;
        vta_did = Some(vta);
        identity = Some(id);
        thread_id = Some(thread);
        _await_lock = lock;
    }
    let ask = Ask {
        categories: args.categories,
        purpose: args.purpose,
        purpose_description: args.purpose_description,
        expires_in: args.expires_in,
    };
    let fancy = {
        use std::io::IsTerminal;
        cli_hcp::fancy_number(std::io::stderr().is_terminal())
    };
    let origin = if args.from_site {
        vta_agent_memory::connect::hcp::link::LinkOrigin::Site
    } else {
        Default::default()
    };
    // One scan, the VTA fetching: the owner is built on the socket the VTA fetched on.
    let mut fetched = None;
    let mut owner = if args.await_fetch {
        let (owner, leg_b) = hcp_await_fetch(
            config_path,
            args.mediator_did.as_deref(),
            &args.label,
            origin,
            qr,
            &mut talk,
        )
        .await?;
        fetched = Some(leg_b);
        owner
    } else {
        owner::open_as(
            &owner::Options {
                config_path: config_path.to_path_buf(),
                vta_did,
                mediator_did: args.mediator_did,
                identity_store: args.identity_store,
            },
            identity,
            &mut talk,
        )
        .await?
    };
    let paired = match (&fetched, &thread_id) {
        (Some(leg_b), _) => {
            cli_hcp::pair_fetched(
                &owner.agent,
                leg_b,
                &ask.request(),
                fancy,
                &mut talk,
                &owner.paths,
            )
            .await?
        }
        (None, Some(thread_id)) => {
            cli_hcp::pair_on_thread(
                &owner.agent,
                &ask.request(),
                thread_id,
                fancy,
                &mut talk,
                &owner.paths,
                &mut |_| {},
            )
            .await?
        }
        (None, None) => {
            cli_hcp::pair_for(
                &owner.agent,
                &ask.request(),
                qr,
                fancy,
                origin,
                &mut talk,
                &owner.paths,
                &mut |_| {},
            )
            .await?
        }
    };
    let grant_id = match paired {
        Paired::Granted { grant_id, .. } => grant_id,
        Paired::NotGranted { message, .. } => {
            owner.close().await;
            anyhow::bail!("{message}");
        }
    };
    let mut out = std::io::stdout();
    let stopped = match questions {
        Some(questions) => {
            for q in &questions {
                let result =
                    cli_hcp::ask(&owner.agent, &grant_id, q, &ask.purpose, &owner.paths).await;
                use std::io::Write as _;
                writeln!(out, "{}", cli_hcp::answer_line(q, &result))?;
            }
            "done"
        }
        None => {
            // The receive loop ends only when the socket is gone for good: then so does the session.
            let serving = &mut owner.serving;
            let offline = async move {
                let _ = serving.await;
            };
            cli_hcp::answer_lines_until(
                &owner.agent,
                &grant_id,
                &ask.purpose,
                tokio::io::BufReader::new(tokio::io::stdin()),
                &mut out,
                &owner.paths,
                owner.revoked.clone(),
                offline,
            )
            .await?
        }
    };
    tracing::info!(stopped, "HCP: the session ended");
    owner.close().await;
    if matches!(stopped, "revoked" | "stopped" | "offline") {
        // A stdin read is still pending on a blocking thread, which the runtime waits for when it shuts down: the
        // process would hang until the next line (found live in P9). Everything is written, the acknowledgement went
        // out before the revocation was signalled, and the socket is shut and the owner lock let go (`close`).
        use std::io::Write as _;
        out.flush()?;
        if stopped == "offline" {
            eprintln!("offline: the connection to the mediator could not be rebuilt");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    Ok(())
}

/// `hcp connect --await-vta`, the first half: a one-time peer address on the mediator, one code on stderr, and the
/// phone's one answer. Answers the VTA it named, the HCP identity whose `did:key` the code carried (kept in memory:
/// the request is signed by it), and the request's thread. A no or a code that expired ends the process with its
/// documented status (3, 4) once the mailbox is shut.
#[cfg(feature = "hcp")]
async fn hcp_await_vta(
    config_path: &std::path::Path,
    mediator_did: Option<&str>,
    identity_store: Option<&std::path::Path>,
    label: &str,
    origin: vta_agent_memory::connect::hcp::link::LinkOrigin,
    qr: vta_agent_memory::cli_hcp::Qr,
    talk: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<(
    String,
    vta_agent_memory::connect::hcp::identity::HcpIdentity,
    String,
    Option<vta_agent_memory::connect::hcp::identity::OwnerLock>,
)> {
    use vta_agent_memory::connect::hcp::identity::{self, HcpIdentity};
    use vta_agent_memory::connect::hcp::vta_ask::{
        AskCode, Awaited, EXIT_DECLINED, EXIT_EXPIRED, MAX_LIFETIME_SECS,
    };
    use vta_agent_memory::connect::hcp::vta_ask_mailbox::PeerMailbox;
    let mediator = match mediator_did {
        Some(m) => m.to_string(),
        None => {
            let vta =
                vta_agent_memory::cli_hcp::owner::vta_did(config_path, None).map_err(|e| {
                    anyhow::anyhow!(
                        "no mediator to receive the answer on ({e}): pass one with --mediator-did"
                    )
                })?;
            vta_agent_memory::setup::discover_didcomm_endpoint(&vta, None, None)
                .await?
                .0
        }
    };
    // The code carries the identity's key before the VTA is known: from the identity store when there is one (the same
    // key as last time), else a new one that is kept in memory only.
    let mut kept_store = None;
    let (identity, lock) = match identity_store {
        Some(dir) => {
            let (store, dir) = identity::store_in(dir)?;
            let service = vta_agent_memory::config::Config::load(config_path)
                .map(|c| c.identity.service_name)
                .unwrap_or_else(|_| vta_agent_memory::enrol::SERVICE_NAME.to_string());
            let lock = identity::OwnerLock::acquire(
                &identity::owner_lock_dir()?,
                &identity::store_lock_service(&service, &dir),
                identity::AWAIT_SESSION_KEY,
            )?;
            let (id, _) = identity::load_or_create_await(&store)?;
            kept_store = Some(store);
            (id, Some(lock))
        }
        None => (HcpIdentity::mint_in_memory()?, None),
    };
    let mailbox = PeerMailbox::open(&mediator).await?;
    let code = AskCode::new(
        mailbox.did(),
        &identity.did,
        label,
        chrono::Utc::now(),
        MAX_LIFETIME_SECS,
    )?
    .with_origin(origin);
    let awaited = vta_agent_memory::cli_hcp::await_vta_answer(
        &mailbox,
        &code,
        qr,
        talk,
        &vta_agent_memory::hcp::clock::SystemClock,
    )
    .await;
    mailbox.shutdown().await;
    match awaited? {
        Awaited::Yes { vta_did } => {
            // The phone named the VTA: keep this identity for it too, so a later `--vta-did` ask from the same store
            // is the same requester (the name the phone kept for it), not a new, unnamed key.
            if let Some(store) = &kept_store {
                identity::keep_await_for_vta_or_warn(store, &identity, &vta_did);
            }
            Ok((vta_did, identity, code.thread_id(), lock))
        }
        Awaited::Declined => std::process::exit(EXIT_DECLINED),
        Awaited::Expired => std::process::exit(EXIT_EXPIRED),
    }
}

/// `hcp connect --await-fetch`, the first half: a fresh `did:peer` HCP identity on the mediator, one code on stderr,
/// and the VTA's fetch of the request. Answers the owner, built on the socket the VTA fetched on, and the fetch to
/// answer. A code that expired ends the process with status 4 once the socket is shut.
#[cfg(feature = "hcp")]
async fn hcp_await_fetch(
    config_path: &std::path::Path,
    mediator_did: Option<&str>,
    label: &str,
    origin: vta_agent_memory::connect::hcp::link::LinkOrigin,
    qr: vta_agent_memory::cli_hcp::Qr,
    talk: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<(
    vta_agent_memory::cli_hcp::owner::Owner,
    vta_agent_memory::hcp::fetch::LegB,
)> {
    use vta_agent_memory::cli_hcp::owner;
    use vta_agent_memory::connect::hcp::fetch_code::{
        EXIT_EXPIRED, FetchCode, Fetched, MAX_LIFETIME_SECS,
    };
    use vta_agent_memory::connect::hcp::identity::HcpIdentity;
    use vta_agent_memory::connect::hcp::tsp::SiteSession;
    let mediator = match mediator_did {
        Some(m) => m.to_string(),
        None => {
            let vta = owner::vta_did(config_path, None).map_err(|e| {
                anyhow::anyhow!(
                    "no mediator for the agent's address ({e}): pass one with --mediator-did"
                )
            })?;
            vta_agent_memory::setup::discover_didcomm_endpoint(&vta, None, None)
                .await?
                .0
        }
    };
    let identity = HcpIdentity::mint_peer(&mediator)?;
    // The VTA is not known yet; `vta_did` is set once it fetches.
    let mut connect = owner::sdk_connect(&identity, &mediator, "");
    let site = SiteSession::open(&connect)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    let code = FetchCode::new(&identity.did, label, chrono::Utc::now(), MAX_LIFETIME_SECS)?
        .with_origin(origin);
    let resolver = match vta_sdk::resolver::shared_did_resolver_from_env().await {
        Ok(r) => vta_sdk::trust_task_proof::TrustTaskVmResolver::new(r),
        Err(e) => anyhow::bail!("no DID resolver for the VTA's proofs: {e}"),
    };
    let fetched = vta_agent_memory::cli_hcp::await_fetch_shown(
        &site,
        &code,
        &identity.holder_key()?,
        &resolver,
        qr,
        talk,
        &vta_agent_memory::hcp::clock::SystemClock,
    )
    .await;
    let leg_b = match fetched {
        Ok(Fetched::Fetch(leg_b)) => *leg_b,
        Ok(Fetched::Expired) => {
            site.shutdown().await;
            std::process::exit(EXIT_EXPIRED);
        }
        Err(e) => {
            site.shutdown().await;
            return Err(e);
        }
    };
    connect.vta_did = leg_b.vta_did.clone();
    let owner = owner::open_fetched(config_path, identity, site, connect, talk).await?;
    Ok((owner, leg_b))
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
async fn serve_room(config_path: &std::path::Path, channel: bool) -> anyhow::Result<()> {
    let mut server = vta_agent_memory::room_server::RoomMcp::new(config_path);
    if !channel {
        server = server.without_channel();
    }
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

/// Start the room-only session (plan D56): [`room_session_command`](vta_agent_memory::room_server::room_session_command),
/// shown with `--print`, run otherwise.
fn room_session(
    config_path: &std::path::Path,
    print: bool,
    share_login: bool,
    no_share_login: bool,
    claude_args: &[String],
) -> anyhow::Result<()> {
    use vta_agent_memory::room_server::{room_session_command, set_sharing_login, shown};
    let exe = std::env::current_exe()?;
    let mut command = room_session_command(&exe, config_path, claude_args, share_login)?;
    // The choice is kept for the background room turns too (it holds no credential): set by --share-login once a
    // token was found, and cleared by --no-share-login. `--print` only shows the command and changes nothing.
    match (print, share_login, no_share_login) {
        (false, true, _) => set_sharing_login(config_path, true)?,
        (false, _, true) => set_sharing_login(config_path, false)?,
        _ => {}
    }
    let text = shown(&command);
    if print {
        println!("{text}");
        return Ok(());
    }
    // While this session runs, `serve` starts no background room turn, so the two never read the room inbox at once.
    // Its own lock first (no new turn starts, and a turn in flight is ended by the runner), then the turn-running
    // lock, held for the whole session: a turn that started first ends before this session reads anything.
    use vta_agent_memory::room_turns::{SessionLock, TURN_TIMEOUT};
    // `serve`'s runner looks at this lock once a second, holding it for that instant: a few short tries tell that look
    // from a session that is really running.
    let mut tries = 0;
    let _lock = loop {
        if let Some(l) = SessionLock::try_acquire(config_path, SessionLock::INTERACTIVE)? {
            break l;
        }
        tries += 1;
        if tries >= 15 {
            anyhow::bail!("another room session is already running for this agent");
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    let deadline = std::time::Instant::now() + TURN_TIMEOUT + std::time::Duration::from_secs(30);
    let mut said = false;
    let _no_turn = loop {
        if let Some(l) = SessionLock::try_acquire(config_path, SessionLock::TURN_RUNNING)? {
            break l;
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!("a background room turn is still running; try again in a minute");
        }
        if !said {
            eprintln!(
                "A background room turn is finishing; the room session starts when it has ended."
            );
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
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
    // The session key of a paired agent that went to standby: it asks for the chat again later.
    let mut standby_paired: Option<String> = None;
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
                standby_paired = paired.take();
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
    // What the MCP client calls itself, once it has connected: the owner's heartbeat carries it as the agent's claim.
    let host_claim = vta_agent_memory::connect::host::HostClaimCell::default();
    let mut mcp = MemoryMcp::new(lazy.clone());
    // `context_query` (feature `hcp`): connects as the HCP identity on its first call, under that identity's owner
    // lock, so `serve` and `hcp connect` never both hold its socket. Never in the room session.
    #[cfg(feature = "hcp")]
    let hcp = Arc::new(vta_agent_memory::connect::hcp::plugin::OwnedHcp::new(
        config_path,
    ));
    #[cfg(feature = "hcp")]
    {
        mcp = mcp.with_hcp(hcp.clone());
        // No grant is held yet, so no "Answers on" permit counts (B8); a deny stays.
        vta_agent_memory::connect::hcp::answers::forget_permit(
            &vta_agent_memory::connect::hcp::answers::path_beside(config_path),
            None,
        );
    }
    if paired.is_some() {
        mcp = mcp.with_connect(Arc::new(vta_agent_memory::server::ConnectSide {
            config_path: config_path.to_path_buf(),
            outbox: outbox.clone(),
            host_claim: host_claim.clone(),
        }));
        if !channel {
            mcp = mcp.without_channel();
        }
    }

    // The chat's background work (rooms, headless turns, the owner's mediator session) starts here for the holder, or
    // later for a standby serve that takes the chat over (see below).
    let rooms_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let turns_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let chat: Arc<std::sync::Mutex<Option<ChatTasks>>> = Arc::new(std::sync::Mutex::new(None));
    let standby_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut takeover = None;
    if let (Some(session_key), Some(lock)) = (paired.clone(), _chat_lock) {
        let tasks = start_chat(
            &lazy,
            config_path,
            session_key,
            &outbox,
            &host_claim,
            &rooms_stop,
            &turns_stop,
            lock,
        );
        *chat.lock().unwrap() = Some(tasks);
    } else if let Some(session_key) = standby_paired {
        // Standby: ask again now and then, and take the chat over when its holder has ended. The model's tools were
        // listed at start (no `reply`/`inbox`/channel here), so a restart of the session gets those back; the owner,
        // rooms and headless turns start at once.
        let (lazy, config_path, outbox, host_claim) = (
            lazy.clone(),
            config_path.to_path_buf(),
            outbox.clone(),
            host_claim.clone(),
        );
        let (chat, rooms_stop, turns_stop, standby_stop) = (
            chat.clone(),
            rooms_stop.clone(),
            turns_stop.clone(),
            standby_stop.clone(),
        );
        takeover = Some(tokio::spawn(async move {
            let lock = vta_agent_memory::connect::holder::wait_for_chat(
                vta_agent_memory::connect::holder::path_beside(&config_path),
                std::process::id(),
                vta_agent_memory::connect::holder::STANDBY_RETRY,
                &standby_stop,
            )
            .await;
            let Some(lock) = lock else { return };
            let line = "the serve that held this agent's chat has ended; this serve now holds it (restart the session to get the reply and inbox tools back)";
            eprintln!("vta-agent-memory: {line}");
            tracing::info!("{line}");
            // A memory call in the standby may already have opened a session that flushes the mailbox. Choose to keep
            // it, then drop that session so the owner's connect (and the next memory call) opens one that does.
            lazy.keep_inbox();
            lazy.reset().await;
            let tasks = start_chat(
                &lazy,
                &config_path,
                session_key,
                &outbox,
                &host_claim,
                &rooms_stop,
                &turns_stop,
                lock,
            );
            *chat.lock().unwrap() = Some(tasks);
        }));
    }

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
    // The HCP connection, if one was opened: a revocation's acknowledgement in flight is sent (waited for briefly)
    // before its socket is shut and its owner lock let go.
    #[cfg(feature = "hcp")]
    hcp.shutdown().await;
    // A standby that never got the chat stops asking; one that did has its tasks in `chat`.
    standby_stop.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(takeover) = takeover {
        takeover.abort();
        let _ = takeover.await;
    }
    let tasks = chat.lock().unwrap().take();
    if let Some(ChatTasks {
        owner,
        rooms,
        turns,
        _lock,
    }) = tasks
    {
        // The owner first: it uses the client `lazy` is about to close. Aborted only at an await, never between a seen
        // id's claim and its inbox line, which run without one.
        owner.abort();
        let _ = owner.await;
        rooms_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        turns_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = turns.await;
        // It looks at the flag at least once a second between passes.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), rooms).await;
    }
    lazy.shutdown().await;
    served
}

/// What a `serve` that holds the agent's chat runs in the background, and the lock that keeps it the only one.
struct ChatTasks {
    owner: tokio::task::JoinHandle<()>,
    rooms: tokio::task::JoinHandle<()>,
    turns: tokio::task::JoinHandle<()>,
    _lock: vta_agent_memory::connect::holder::ChatLock,
}

/// Start the chat's background work: the rooms, the headless room turns and the owner's mediator session. Called by
/// the `serve` that holds the chat, at start, or by a standby one that has taken it over.
#[allow(clippy::too_many_arguments)]
fn start_chat(
    lazy: &Arc<vta_agent_memory::lazy::LazyStore>,
    config_path: &std::path::Path,
    session_key: String,
    outbox: &Arc<std::sync::Mutex<vta_agent_memory::connect::mediator::Outbox>>,
    host_claim: &vta_agent_memory::connect::host::HostClaimCell,
    rooms_stop: &Arc<std::sync::atomic::AtomicBool>,
    turns_stop: &Arc<std::sync::atomic::AtomicBool>,
    lock: vta_agent_memory::connect::holder::ChatLock,
) -> ChatTasks {
    // This serve owns the agent's chat: its mediator session keeps what was queued while it was away.
    lazy.keep_inbox();
    // The room read grant's first start (step R4): no window without a grant, no earlier posts baked into a queued line.
    vta_agent_memory::connect::room_recent::upgrade(config_path);
    // A paired agent's rooms (plan D53, D56): read here, on the one VTA connection, for the room-only session, and
    // its replies written here. Nothing of a room reaches this session's model: room lines go to the room inbox.
    let rooms = {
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
    };
    // Headless room turns (Alberto, 2026-12-05): this `serve` answers room mentions in the background, one `claude -p`
    // turn at a time, while no interactive room session runs. Each turn has the room session's isolation (D56).
    let turns = {
        let config_path = config_path.to_path_buf();
        let stop = turns_stop.clone();
        tokio::spawn(async move {
            let Ok(exe) = std::env::current_exe() else {
                return;
            };
            let runner = vta_agent_memory::room_turns::TurnRunner {
                program: "claude".into(),
                exe,
                config_path,
                timeout: vta_agent_memory::room_turns::TURN_TIMEOUT,
                backoff: vta_agent_memory::room_turns::TURN_BACKOFF,
                // Every turn bills the account the room session signs in with: a rolling cap, kept across restarts.
                per_window: vta_agent_memory::room_turns::turns_per_hour(
                    std::env::var(vta_agent_memory::room_turns::TURNS_PER_HOUR_ENV)
                        .ok()
                        .as_deref(),
                ),
                window: vta_agent_memory::room_turns::TURN_WINDOW,
            };
            vta_agent_memory::room_turns::keep_turns(
                &runner,
                || std::env::vars_os().collect(),
                &stop,
            )
            .await
        })
    };
    // The agent's one mediator session: owned here, in the background, so `serve` starts whatever the VTA does.
    let owner = {
        let lazy = lazy.clone();
        let config_path = config_path.to_path_buf();
        let outbox = outbox.clone();
        let host_claim = host_claim.clone();
        tokio::spawn(async move {
            if let Err(e) = run_connect_owner(&lazy, &config_path, outbox, host_claim).await {
                tracing::warn!(error = %e, "the agent's mediator session stopped");
            }
        })
    };
    ChatTasks {
        owner,
        rooms,
        turns,
        _lock: lock,
    }
}

/// `daemon` (plan §3.12, step 7.19): the owner's mediator session as `serve` runs it, with a turn command as the host
/// in place of an MCP client ([`vta_agent_memory::daemon`]). Runs until SIGINT or SIGTERM; a stop waits for the turn
/// under way, which `--turn-timeout` bounds. Rooms are not read here: the room-only session runs beside `serve`.
async fn daemon(
    config_path: &std::path::Path,
    turn: vta_agent_memory::daemon::TurnCommand,
    input: vta_agent_memory::daemon::TurnInput,
    memory: bool,
    host_claim: Option<vta_agent_memory::connect::host::HostClaim>,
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
    let lazy = Arc::new(vta_agent_memory::lazy::LazyStore::new(config_path));
    // The headless daemon owns the agent's chat (paired, checked above): keep what was queued while it was away.
    lazy.keep_inbox();
    let outbox = Arc::new(std::sync::Mutex::new(
        vta_agent_memory::connect::mediator::Outbox::new(),
    ));
    let host_cell = vta_agent_memory::connect::host::HostClaimCell::default();
    host_cell.set(host_claim);
    let owner = {
        let host_claim = host_cell;
        let lazy = lazy.clone();
        let config_path = config_path.to_path_buf();
        let outbox = outbox.clone();
        tokio::spawn(async move {
            if let Err(e) = run_connect_owner(&lazy, &config_path, outbox, host_claim).await {
                tracing::warn!(error = %e, "the agent's mediator session stopped");
            }
        })
    };

    // The memory tools for the turn, served here over the one session's store, bound before any turn can start.
    let mut memory_socket = None;
    let mut turn_env = Vec::new();
    #[cfg(unix)]
    if memory {
        let listener = vta_agent_memory::turn_memory::bind(config_path)?;
        memory_socket = Some(tokio::spawn(vta_agent_memory::turn_memory::serve_socket(
            listener,
            lazy.clone(),
            // The daemon is paired (checked above): the turn's memory server is a paired agent's, as in `serve`.
            Some(Arc::new(vta_agent_memory::server::ConnectSide {
                config_path: config_path.to_path_buf(),
                outbox: outbox.clone(),
                // The turn's own client is not the owner's host: its name is not reported.
                host_claim: Default::default(),
            })),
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
    let paths = vta_agent_memory::connect::inbox::Paths::beside(config_path);
    let prompts = input == vta_agent_memory::daemon::TurnInput::Prompt;
    let host = Arc::new(
        CommandHost::with_input(turn, input)
            .with_env(turn_env)
            .with_memory_tools(memory),
    );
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
        // A prompt turn starts with the agent's memory recalled, as the plugin's `SessionStart` hook starts a Claude
        // Code session: read only when the owner's chat is waiting, over the daemon's own session.
        if prompts {
            vta_agent_memory::daemon::refresh_recalled(
                &host,
                &paths,
                vta_agent_memory::daemon::RECALL_TIMEOUT,
                || {
                    // A task of its own, so running out of time stops the wait and not the read. The read may be the
                    // one connecting the daemon's only session: dropped half way, that session would be left open with
                    // no one holding it.
                    let lazy = lazy.clone();
                    let read = tokio::spawn(async move { daemon_recall(&lazy).await });
                    async move { read.await.unwrap_or_default() }
                },
            )
            .await;
        }
        let pass = {
            let (paths, host) = (paths.clone(), host.clone());
            tokio::task::spawn_blocking(move || deliver_pending(&paths, &*host)).await?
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

/// The memory a daemon's prompt turn starts with: what `recall --format json` gives a Claude Code session's
/// `SessionStart` (the agent's bound memories, ranked for no query, the same body and the same bound), read over the
/// daemon's own store. `None` when there is nothing, or when it could not be read: the turn still has the tools.
async fn daemon_recall(lazy: &vta_agent_memory::lazy::LazyStore) -> Option<String> {
    let read = async {
        let cfg = lazy.config().await?;
        let store = lazy.store().await?;
        turn_recall(&store, cfg.recall_limit).await
    };
    match read.await {
        Ok(body) => body,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "memory recall for the turn unavailable; it runs without it");
            None
        }
    }
}

/// [`daemon_recall`] over a connected store: the recalled memories, at most `limit`, or `None` when there are none.
async fn turn_recall(store: &Store, limit: usize) -> anyhow::Result<Option<String>> {
    let memories = store.memories().join("`, `");
    let recall = store.recall_bound("", None, limit).await?;
    unreadable(&recall.unavailable, true);
    let entries: Vec<_> = recall.hits.iter().map(|(_, h)| &h.entry).collect();
    if entries.is_empty() && recall.refused.is_empty() && recall.credentials.is_empty() {
        return Ok(None);
    }
    Ok(Some(recall_body(
        &memories,
        entries,
        &recall.refused,
        &recall.credentials,
        false,
        Some(MAX_HOOK_CONTEXT_BYTES),
    )))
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
    use vta_agent_memory::connect::room_watch;
    // The watch address (rooms/watch): a mailbox on the agent's mediator, open while rooms are offered, whose signals
    // read the rooms at once. The poll's cadence stays, so without it the rooms are read as before. Both end on `stop`.
    let watch = room_watch::SharedMailbox::default();
    tokio::join!(
        room_poll::run_rooms_watched(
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
            &watch,
        ),
        room_watch::keep_mailbox(
            config_path,
            || async {
                let cfg = lazy.config().await?;
                Ok(vta_agent_memory::setup::discover_didcomm_endpoint(
                    cfg.identity.vta_did(),
                    None,
                    None,
                )
                .await?
                .0)
            },
            &watch,
            stop,
        ),
    );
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

/// The HCP identity's key at this configuration's VTA, if one was minted (never mints one).
#[cfg(feature = "hcp")]
fn hcp_binding_key(cfg: &Config) -> Option<vta_sdk::trust_task_sign::HolderKey> {
    use vta_agent_memory::connect::hcp::identity::session_key_for_hcp;
    let store = vta_sdk::session::SessionStore::new(
        &cfg.identity.service_name,
        cfg.identity.sessions_dir.clone(),
    );
    let session = store.loaded_session(&session_key_for_hcp(&cfg.identity.vta_did))?;
    vta_sdk::trust_task_sign::HolderKey::from_did_key(
        &session.client_did,
        &session.private_key_multibase,
    )
    .ok()
}

/// Run the owner over the client `lazy` connects, until `serve` ends. The pairing is read when the owner opens and
/// again whenever it changes on disk (a new `pair`): the owner is then reopened on the new pairing, on a fresh
/// connection, instead of carrying on with the one `serve` started with.
async fn run_connect_owner(
    lazy: &vta_agent_memory::lazy::LazyStore,
    config_path: &std::path::Path,
    outbox: Arc<std::sync::Mutex<vta_agent_memory::connect::mediator::Outbox>>,
    host_claim: vta_agent_memory::connect::host::HostClaimCell,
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
        let inbound = owner::Owner::open(
            config_path,
            session.client_did,
            cfg.identity.vta_did.clone(),
            chrono::Utc::now(),
        )?
        .with_agent_key(agent_key)
        // This process runs the agent's session (`serve` holding the chat, or `daemon`): it alone tells Keyring the
        // agent is there.
        .with_heartbeat()
        .with_host_claim(host_claim.clone());
        // Once the HCP identity is minted for this VTA, tell Keyring it is this agent's too (one chat message). It is
        // minted on the first `context_query`, which can come after this owner opened, so the key is read again on
        // each refill until there is one.
        #[cfg(feature = "hcp")]
        let inbound = {
            let cfg = cfg.clone();
            inbound.with_hcp_binding_lookup(Box::new(move || hcp_binding_key(&cfg)))
        };
        let mut inbound = inbound;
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
        let empty =
            entries.is_empty() && recall.refused.is_empty() && recall.credentials.is_empty();
        let cap = hook_mode.then_some(MAX_HOOK_CONTEXT_BYTES);
        let body = recall_body(
            &memories,
            entries,
            &recall.refused,
            &recall.credentials,
            full,
            cap,
        );
        Ok::<_, anyhow::Error>((body, empty))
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

/// The text `recall` prints: the memories, then the Keyring-managed items. The credentials block is bounded by its
/// own line limits and is rendered first, so the memories get what is left of `cap` and the whole stays within it.
fn recall_body(
    memories: &str,
    entries: Vec<&record::Entry>,
    refused: &[Refused],
    credentials: &[vta_agent_memory::store::CredentialItem],
    full: bool,
    cap: Option<usize>,
) -> String {
    let block = render_credentials(credentials);
    if entries.is_empty() && refused.is_empty() && !credentials.is_empty() {
        return block;
    }
    let cap = cap.map(|c| c.saturating_sub(block.len()));
    let mut body = render_memories(memories, entries, refused, full, cap);
    body.push_str(&block);
    body
}

async fn list(config_path: &std::path::Path, kind: Option<String>) -> anyhow::Result<()> {
    let (_cfg, store) = open(config_path).await?;
    let kind = parse_kind(kind.as_deref())?;
    let memories = store.memories().join("`, `");
    let result = store.list_bound(kind).await;
    let spanned = finish(store, result).await?;
    unreadable(&spanned.unavailable, false);
    // In bound order, each memory in key order.
    let (mut entries, mut refused, mut credentials) = (Vec::new(), Vec::new(), Vec::new());
    for (_, mut listing) in spanned.found {
        listing.entries.sort_by_key(|e| e.key.to_string());
        entries.extend(listing.entries);
        refused.extend(listing.refused);
        credentials.extend(listing.credentials);
    }
    println!(
        "{}{}",
        render_memories(&memories, entries.iter().collect(), &refused, false, None),
        render_credentials(&credentials)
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
    if vta_agent_memory::store::is_credential_key(key) {
        anyhow::bail!(vta_agent_memory::store::CREDENTIAL_MANAGED);
    }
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

/// The Keyring-managed items a recall or list found, by key and label only: never a body, which `memory_get` of
/// the key returns on request. Empty when there are none. Fenced like every other listed text.
fn render_credentials(items: &[vta_agent_memory::store::CredentialItem]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "# Items managed by Keyring\n\nRead one with `memory_get` when it is needed; they cannot be \
         changed here.\n",
    );
    for c in items.iter().take(50) {
        // The key is stored text like any other: no control characters (a newline would end the line, a backtick
        // the code span) and a bounded length. The label is already cleaned and capped by `of_key`.
        let key: String = c
            .key
            .chars()
            .map(|ch| {
                if ch.is_control() || ch == '`' {
                    ' '
                } else {
                    ch
                }
            })
            .take(MAX_CREDENTIAL_KEY_CHARS)
            .collect();
        out.push_str(&format!("\n- `{key}` — {}", c.label));
    }
    if items.len() > 50 {
        out.push_str(&format!("\n- … and {} more", items.len() - 50));
    }
    out.push('\n');
    format!("\n{}", Fence::new(Provenance::Context).wrap(&out))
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

    let ended = pair_mailbox::serve(
        &mailbox,
        &mediator_did,
        &mut half,
        &plan.pin,
        chrono::Utc::now,
        &mut |line| shown_to.show(line),
        pair_mailbox::LINGER,
    )
    .await;
    // The mediator allows one socket per DID, and K_t signs in at the VTA next.
    mailbox.0.shutdown().await;
    let (vta_did, granter_did) = match ended? {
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
        old.stash_key.clone(),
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

/// The integration tests' stand-in for the VTA's memory keyspace.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_daemon_turn_starts_from_what_the_store_holds_and_from_nothing_when_it_is_empty() {
        let (store, _vta) = common::store_with("proj");
        // An empty memory is nothing to say, not an empty section.
        assert_eq!(turn_recall(&store, 8).await.unwrap(), None);
        for (name, about) in [
            ("Grade", "Is in the 10th grade"),
            ("Club", "Plays in the chess club"),
        ] {
            store
                .save(&record::MemoryRecord::new(
                    MemoryType::User,
                    name,
                    about,
                    "said in chat",
                    vec![],
                ))
                .await
                .unwrap();
        }
        let body = turn_recall(&store, 8).await.unwrap().expect("two memories");
        assert!(body.contains("Is in the 10th grade"), "{body}");
        assert!(body.contains("Plays in the chess club"), "{body}");
        assert!(body.contains("`proj`"), "{body}");
        // Stored text is data: it comes inside the fence.
        assert!(body.contains("<<<UNTRUSTED-MEMORY:"), "{body}");
        // The configured limit holds.
        let one = turn_recall(&store, 1).await.unwrap().expect("one memory");
        assert_eq!(
            [
                one.contains("Is in the 10th grade"),
                one.contains("Plays in the chess club")
            ]
            .iter()
            .filter(|said| **said)
            .count(),
            1,
            "{one}"
        );
    }

    #[tokio::test]
    async fn a_daemon_recall_that_cannot_be_read_is_no_recall() {
        let lazy = vta_agent_memory::lazy::LazyStore::new("/nonexistent/config.json");
        assert_eq!(daemon_recall(&lazy).await, None);
    }

    #[test]
    fn credentials_render_as_key_and_label_inside_a_fence() {
        use vta_agent_memory::store::CredentialItem;
        assert_eq!(render_credentials(&[]), "");
        let out = render_credentials(&[CredentialItem::of_key("credential/school%20id")]);
        assert!(
            out.contains("`credential/school%20id` — school id"),
            "{out}"
        );
        assert!(out.contains("memory_get"), "{out}");
    }
    #[test]
    fn credential_key_is_sanitised_and_capped() {
        use vta_agent_memory::store::CredentialItem;
        let out = render_credentials(&[CredentialItem::of_key("credential/a\nb`c\u{7}d")]);
        assert!(out.contains("`credential/a b c d` — "), "{out}");
        let long = format!("credential/{}", "k".repeat(5000));
        let out = render_credentials(&[CredentialItem::of_key(&long)]);
        let line = out.lines().find(|l| l.starts_with("- `")).expect("a line");
        assert!(line.len() < 200 + 120 + 20, "{} bytes", line.len());
        assert!(out.len() < 1024, "{} bytes", out.len());
    }

    #[test]
    fn more_than_fifty_credentials_are_summarised() {
        use vta_agent_memory::store::CredentialItem;
        let items: Vec<_> = (0..53)
            .map(|i| CredentialItem::of_key(&format!("credential/id{i}")))
            .collect();
        let out = render_credentials(&items);
        assert_eq!(out.matches("\n- `credential/").count(), 50, "{out}");
        assert!(out.contains("- … and 3 more"), "{out}");
        let exactly: Vec<_> = items.into_iter().take(50).collect();
        assert!(!render_credentials(&exactly).contains("more"));
    }

    #[test]
    fn hook_output_with_credentials_only_has_no_memories_section() {
        use vta_agent_memory::store::{CredentialItem, Recall};
        let recall = Recall {
            credentials: vec![CredentialItem::of_key("credential/school%20id")],
            ..Default::default()
        };
        let out = recall_body(
            "proj",
            vec![],
            &recall.refused,
            &recall.credentials,
            false,
            Some(MAX_HOOK_CONTEXT_BYTES),
        );
        assert!(out.contains("Items managed by Keyring"), "{out}");
        assert!(
            out.contains("`credential/school%20id` — school id"),
            "{out}"
        );
        assert!(!out.contains("Stored memories"), "{out}");
    }

    #[test]
    fn hook_output_with_long_keys_stays_under_the_cap() {
        use vta_agent_memory::store::{CredentialItem, Recall};
        let body = "b".repeat(record::MAX_BODY_BYTES);
        let entries: Vec<Entry> = (0..100)
            .map(|i| entry(MemoryType::Project, &format!("m{i}"), "d", &body))
            .collect();
        let recall = Recall {
            credentials: (0..60)
                .map(|i| CredentialItem::of_key(&format!("credential/{i}{}", "k".repeat(50_000))))
                .collect(),
            ..Default::default()
        };
        let out = recall_body(
            "proj",
            entries.iter().collect(),
            &recall.refused,
            &recall.credentials,
            true,
            Some(MAX_HOOK_CONTEXT_BYTES),
        );
        assert!(
            out.len() <= MAX_HOOK_CONTEXT_BYTES,
            "{} bytes is over the cap",
            out.len()
        );
        assert!(out.contains("Items managed by Keyring"));
        assert!(out.contains("and 10 more"));
    }

    #[tokio::test]
    async fn cli_forget_refuses_a_credential_key_before_opening_anything() {
        let err = forget(
            std::path::Path::new("/nonexistent/config.toml"),
            "credential/abc",
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), vta_agent_memory::store::CREDENTIAL_MANAGED);
        let padded = forget(
            std::path::Path::new("/nonexistent/config.toml"),
            "  credential/abc",
        )
        .await
        .unwrap_err();
        assert_eq!(
            padded.to_string(),
            vta_agent_memory::store::CREDENTIAL_MANAGED
        );
    }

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

    /// The one-scan code can carry the site marker (#109): `--await-vta` and `--from-site` parse together, for both
    /// `hcp connect` and `hcp ask`. `--await-vta` still names no VTA, so it conflicts with `--vta-did`.
    #[cfg(feature = "hcp")]
    #[test]
    fn hcp_connect_takes_await_vta_with_from_site_and_not_with_a_vta_did() {
        let base = ["vta-agent-memory", "hcp", "connect"];
        let args = |extra: &[&'static str]| [&base[..], extra].concat();
        assert!(
            Cli::try_parse_from(args(&["--await-vta", "--from-site"])).is_ok(),
            "--await-vta and --from-site must parse together"
        );
        assert!(
            Cli::try_parse_from([
                "vta-agent-memory",
                "hcp",
                "ask",
                "--await-vta",
                "--from-site",
                "q"
            ])
            .is_ok(),
            "and for `hcp ask`"
        );
        // Controls: each alone parses; `--vta-did` with `--from-site` parses; `--vta-did` with `--await-vta` does not.
        assert!(Cli::try_parse_from(args(&["--await-vta"])).is_ok());
        assert!(Cli::try_parse_from(args(&["--from-site"])).is_ok());
        assert!(Cli::try_parse_from(args(&["--vta-did", "did:key:zV", "--from-site"])).is_ok());
        assert!(Cli::try_parse_from(args(&["--vta-did", "did:key:zV", "--await-vta"])).is_err());
        assert!(
            Cli::try_parse_from(args(&[
                "--await-vta",
                "--from-site",
                "--vta-did",
                "did:key:zV"
            ]))
            .is_err(),
            "a VTA DID with --await-vta stays a conflict even with --from-site"
        );
    }

    /// `--await-fetch` (the one-scan fetch) parses with `--from-site`, and names no VTA: it conflicts with
    /// `--vta-did` and with `--await-vta`.
    #[cfg(feature = "hcp")]
    #[test]
    fn hcp_connect_takes_await_fetch_alone_or_with_from_site() {
        let base = ["vta-agent-memory", "hcp", "connect"];
        let args = |extra: &[&'static str]| [&base[..], extra].concat();
        assert!(Cli::try_parse_from(args(&["--await-fetch"])).is_ok());
        assert!(Cli::try_parse_from(args(&["--await-fetch", "--from-site"])).is_ok());
        assert!(Cli::try_parse_from(args(&["--await-fetch", "--await-vta"])).is_err());
        assert!(Cli::try_parse_from(args(&["--await-fetch", "--vta-did", "did:key:zV"])).is_err());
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
