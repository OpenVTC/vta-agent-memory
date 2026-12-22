# The provider and host matrix (agent connect step 7.25)

The Keyring agent-connect plan (§3.18, step 7.25, test `agent-connect-p2-matrix`) asks for provider adapters on the
headless daemon, and for at least three host or model combinations that pass the conformance suite of step 7.24. The
combinations tested, and their versions, are recorded here.

The suite is in `tests/conformance.rs`: pairing, chat in, a non-owner message dropped, chat out, a memory refused
outside the bound set, and revoke refused on the next call. Each combination runs the whole suite. Only the
front-end changes between them. The core (the owner process, sender gate, inbox, reply and store) is the same in
every cell.

## Provider adapters

`vta-agent-memory daemon --provider NAME [--model MODEL]` runs a model CLI in print mode as the turn command
(`src/provider.rs`). The CLI must be on `PATH` and signed in on its own; the daemon reads no key and links no vendor
library. The event is given to the CLI as a plain prompt on stdin: the instructions, the header lines `kind:`,
`senderRole:` and `fromDid:`, then the fenced message. Its stdout is the answer. Only an answer to the owner's own
chat is sent back to Keyring.

| Name | Runs | Model |
|---|---|---|
| `claude` | `claude -p --output-format text --no-session-persistence [--model M]` | optional |
| `codex` | `codex exec --skip-git-repo-check [-m M] -` | optional |
| `ollama` | `ollama run M` | required |
| `llm` | `llm [-m M]` (any model its plugins reach) | optional |

### The memory tools in a provider's turn

A turn is given the memory tools (and not the plugin's own `serve`, which would take over the agent's one mediator
session) only where the CLI can be told to use one MCP server and no other. The tools come from the daemon through
`memory-bridge` (`src/turn_memory.rs`).

| Name | Memory tools in the turn | How |
|---|---|---|
| `claude` | yes | `--strict-mcp-config --allowedTools=mcp__vta-memory --mcp-config FILE` |
| `codex` | yes, run live once (see Live) | `--ignore-user-config --ephemeral -s read-only`, `--disable` for apps, plugins, remote_plugin, browser_use, browser_use_external, computer_use, in_app_browser, hooks, multi_agent and image_generation, `-c web_search="disabled" -c agents.enabled=false`, and the server in line: `-c mcp_servers.vta-memory.{command,args,env,default_tools_approval_mode}` |
| `ollama`, `llm` | no | no such flag; the turn runs without them and the daemon warns at start. Its prompt still carries the recalled memory and the earlier exchanges |

Codex facts (CLI 0.174.0, read from `codex exec --help` and `codex mcp get`, no model run): `-c key=value` takes TOML
and defines an MCP server; `--ignore-user-config` skips `$CODEX_HOME/config.toml` (sign-in kept); a server's
`default_tools_approval_mode = "approve"` is the pre-approval. Limits, not hidden: Codex has no `--strict-mcp-config`
flag, so a project's own `.codex/config.toml` or a managed configuration could still add servers; Codex's own
shell stays, by design: it is part of how Codex works, and `-s read-only` keeps it from writing. It can still read
files the owner can read.

Codex's other built-in tools are features or settings, not MCP servers, so `--ignore-user-config` leaves them on. The
adapter turns off the ones that reach beyond this computer or start more work: `--disable` for the features in the
table, `web_search="disabled"` for web search, and `agents.enabled=false` for sub-agents, because `--disable
multi_agent` alone leaves the newer models their sub-agent tools. Measured with 0.174.0 and `gpt-6-luna`, signed in, on
2026-12-11: without the two settings and the last three features a turn had `web__run`, `image_gen__imagegen` and the
sub-agent tools, and asked to search the web it did. With them it had none of these, and the same request ran no
search. The ignored test `the_installed_codex_knows_every_feature_the_adapter_turns_off` checks the names against the
installed Codex without running a model; run it when the Codex version moves.

A prompt turn carries the recalled memory and the owner's chat, so neither CLI keeps a session file: `--ephemeral` (codex) and `--no-session-persistence` (claude). The daemon only ever runs the owner's own messages (D23), so
neither sees a stranger's text. The `exec` argv is pinned by a unit test; a real Codex turn listing and calling
the tools is the live cell below: the listing and a recall are PASS, a save by tool call is not confirmed.

Codex 0.174.0 probes a stdio MCP server with `server/discover` first and drops that process, then starts a second one that sends `initialize`; each turn therefore starts the tools server twice.

`daemon -- <turn command>` still runs any other program, with the JSON line as input (step 7.19).

**Assumption (plan §11 Q6 (f), still open):** the daemon drives a model through a CLI and has no SDK dependency, as
step 7.19 assumed. An in-process SDK binding, if the maintainers choose one, would be another `HostContract`
implementation behind a feature, and would get its own rows here.

## Pairing on each host

`vta-agent-memory pair` works like signing in on a new device. It prints a QR code and a link, then a six-digit
number on a terminal the person can see. They scan the code with Keyring and type that number on the phone. The
phone names the VTA and the administrator key that grants access, so the person is never asked for a DID. The
number is shown only on the controlling terminal (`/dev/tty`) or in a notice file, never on standard output, so a
host that captures the tool's output cannot read it.

| Host | How `pair` runs |
|---|---|
| Claude Code, or any host whose user can see a terminal | `/pair` (or `vta-agent-memory pair`) in that terminal. |
| A host with no visible terminal (a headless daemon, a CI-style runner, a tool that captures all output) | The person runs `vta-agent-memory pair --notice-file <path>` themselves. The link, then the number, are written to that file, readable by them alone. Without a terminal or a notice file, `pair` refuses before anything is made. |
| A machine that is already paired | A new pairing must name the same VTA and administrator. `pair --force` replaces that pin (it still needs the number and prints what it replaces) and also starts over a pairing still under way. |

- `--pair-mediator <id-or-host>` chooses the mediator the pairing messages go through (default `wm`, Keyring's own).
  It is the pairing step only: the VTA and its own mediator come from the phone and the VTA's DID document.
- `--vta-did` and `--granter-did` are optional asserts that make `pair` refuse any other VTA or administrator.
  They never replace the phone's answer.
- After the grant, the VTA's own record of who made the entry (`createdBy`, read back as the paired agent) must
  equal the administrator the phone named, or nothing is kept.
  **Known gap (real-VTA check, 2026-12-02, `vta:hcp-3ae5defd`):** the VTA refuses that read (`acl/show` needs an
  administrator), so against that VTA `pair` signs in and swaps keys but stops there with nothing kept. The loopback
  tests could not show this. It waits on a VTA that serves the granter to the entry itself (VTI-Q49) or an SDK that
  returns the swap answer.

## Offline (CI)

Each row runs the whole suite in CI on every push, on macOS, with `--all-features` and with the default features.
Keyring, the mediator and the VTA are in-process doubles. In the provider rows, the CLI is a stand-in run by
`/bin/sh` with the adapter's own arguments. It keeps its argv and the prompt it read, and prints a fixed answer. So the
row checks the adapter's command line, the prompt's header and fence, and that the answer to the owner's chat, and
nothing else, goes back as the reply. No model runs in these rows.

| Host | Front-end | Model | Result | Test |
|---|---|---|---|---|
| Claude Code | `serve` (channel notifications) | the host's | PASS (CI) | `the_claude_code_channel_passes_the_conformance_suite` |
| Generic MCP client | `serve --no-channel` (polls `inbox`) | the host's | PASS (CI) | `a_generic_mcp_client_polling_the_inbox_passes_the_conformance_suite` |
| Headless daemon | `daemon -- <turn command>` (JSON line) | the command's | PASS (CI) | `the_headless_daemon_passes_the_conformance_suite` |
| Headless daemon | `--provider claude` (stand-in CLI) | none | PASS (CI) | `the_daemon_with_the_claude_provider_passes_the_conformance_suite` |
| Headless daemon | `--provider codex` (stand-in CLI) | none | PASS (CI) | `the_daemon_with_the_codex_provider_passes_the_conformance_suite` |
| Headless daemon | `--provider ollama` (stand-in CLI) | none | PASS (CI) | `the_daemon_with_the_ollama_provider_passes_the_conformance_suite` |
| Headless daemon | `--provider llm` (stand-in CLI) | none | PASS (CI) | `the_daemon_with_the_llm_provider_passes_the_conformance_suite` |

Recorded at `vta-agent-memory` 0.8.3. "PASS (CI)" means the fork's CI was green on the commit that added the row.
`the_matrix_record_has_a_row_for_every_host_and_provider` fails if an adapter has no row here.

## Live

A live cell runs the P0 exit demo on the lab with a real host or CLI and a real model. Record the date, the CLI's
version (`--version`), the model, and the `vta-agent-memory` commit. Only the Codex daemon cell has been run so far. A cell stays NOT RUN until
a lab run fills it, and the test above refuses a PASS with no version.

| Host | Front-end | CLI version | Model | Result | Date and commit |
|---|---|---|---|---|---|
| Claude Code | `serve` | | | NOT RUN | |
| Generic MCP client | `serve --no-channel` | | | NOT RUN | |
| Headless daemon | `daemon --provider claude` | | | NOT RUN | |
| Headless daemon | `daemon --provider codex` | Codex CLI 0.174.0 (API-key login) | not verified, self-reported GPT-6 | PASS, see note | 2026-12-04, plugin 0.8.4 from `integration/agent-connect` b9bb68f |
| Headless daemon | `daemon --provider ollama` | | | NOT RUN | |
| Headless daemon | `daemon --provider llm` | | | NOT RUN | |

Codex daemon run (about 15 minutes, 21:55Z to 22:10Z): the agent was paired with `pair`, then `daemon --provider codex
--turn-timeout 180` answered phone messages in about 8 s per turn. Asked for its memory tools, it listed all 12
(`context_query`, `inbox`, `memory_context`, `memory_deprecate`, `memory_dispute`, `memory_forget`, `memory_get`,
`memory_list`, `memory_recall`, `memory_retract`, `memory_save`, `reply`). Asked what memories it had, it returned the
5 existing test records, so recall through the tools works. The model name is the model's own claim and was not
verified. Not confirmed: a `memory_save` by tool call (the message was sent; its result was not checked). The per-turn
log line about the memory session is Codex's discovery probe and is harmless.

The exit of step 7.25 ("the model-agnostic claim is evidenced on three combinations") is met offline by the rows
above. The live claim waits for at least three of these cells. Out of the claim, as in §3.18: the quality of a
model's answers, and the host-specific tool-denying hook.
