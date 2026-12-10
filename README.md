# vta-agent-memory

Durable memory for Claude Code, stored in **your own Verifiable Trust Agent**
rather than in the tool.

Memories are ordinary `vta/memory/*` Trust Tasks (`put`, `delete` and `list` at 0.3, `get` at 0.2) against a
VTA you control. They are scoped to one trust context, audited on the VTA, and
included in its encrypted backups. Revoking this machine's access is one
`pnm acl delete`.

> **Name note:** `vta-agent-memory` is descriptive, not a product name. If this
> ships under the Affinidi `Agent[Capability]` house style, the name is the last
> thing to decide, not the first.

## What you get

A Claude Code plugin with:

- **Nine MCP tools** — `memory_recall`, `memory_get`, `memory_save`,
  `memory_retract`, `memory_dispute`, `memory_deprecate`, `memory_forget`,
  `memory_list`, `memory_context`.
- **A skill** (`agent-memory`) that says *when* to save and recall, what is
  worth keeping, and what must never go in. This is most of the value; the tools
  are the easy part.
- **Four slash commands** — `/remember`, `/recall`, `/forget`, `/memories`.
- **A `SessionStart` hook** that loads your memories into a new session before
  you type anything, so the model does not have to remember to ask.

## Install

Needs a VTA you are already logged into with
[`pnm`](https://github.com/OpenVTC/verifiable-trust-infrastructure). Rust is not needed if a prebuilt binary exists
for your machine.

```bash
git clone https://github.com/OpenVTC/vta-agent-memory
cd vta-agent-memory
scripts/install.sh          # prebuilt binary into ~/.cargo/bin, or cargo if there is none
```

Or, without a clone, the one-liner (it downloads the latest release's binary for your machine, checks it against the
release's `SHA256SUMS`, and installs it to `~/.cargo/bin`; it never builds):

```bash
curl -fsSL https://raw.githubusercontent.com/OpenVTC/vta-agent-memory/main/scripts/install.sh | bash
```

Prebuilt binaries are published with each release for Linux (x86_64, aarch64) and macOS (arm64, x86_64). The Linux
binary needs `libdbus-1` installed. A checksum mismatch stops the install and installs nothing. When there is no
prebuilt binary (another platform, no such release, no network) `scripts/install.sh` from a clone falls back to
building with cargo, which needs Rust 1.95+; `--from-source` skips the download, `--version vX.Y.Z` picks a release,
`--dry-run` shows what it would do. Releases are built by `.github/workflows/release.yml` on a `v*` tag.

Then add it to Claude Code. **Two steps** — `claude plugin install <name>`
resolves from *configured marketplaces*, so on its own it reports
"not found in any configured marketplace":

```bash
claude plugin marketplace add OpenVTC/vta-agent-memory
claude plugin install vta-agent-memory@vta-agent-memory
```

The plugin ships Rust source, not a compiled binary, so `bin/vta-agent-memory`
in the repo is a **shim**: `.mcp.json` and the hook invoke it, and it execs
whichever real binary `cargo install` produced. That is what makes a
marketplace install work, where the plugin directory is a fresh clone with no
build artifacts in it. Override the lookup with `$VTA_AGENT_MEMORY_BIN`.

### Chat push needs this flag

Messages from Keyring reach the Claude Code session as pushed events only when Claude Code is started with the
development-channels flag, naming this plugin:

```bash
claude --dangerously-load-development-channels plugin:vta-agent-memory@vta-agent-memory
```

The value is `plugin:<plugin>@<marketplace>`, the same name as the `claude plugin install` line above (checked against
Claude Code 2.1.334, whose `--help` does not list the flag but whose binary accepts it). Without it Claude Code logs
`Channel notifications skipped ... not in --channels list for this session` (in its own name for the server,
`plugin:vta-agent-memory:vta-memory`), nothing is pushed, and messages are only seen when the model calls the `inbox`
tool or you run `vta-agent-memory inbox`. Memory tools and `reply` are unaffected.

It is a *development* channel because Claude Code only lets a plugin push into a session if the plugin is on its
approved channels list, and this one is not (Claude Code's own message: "not on the approved channels allowlist (use
--dangerously-load-development-channels for local dev)"). The flag is the per-session override for a
plugin you chose to run. An organisation can approve the plugin instead (the `allowedChannelPlugins` and
`channelsEnabled` settings in managed settings); no other approval route is known here.

### One serve per agent: install at project scope

Installed at user scope, every Claude Code session on the machine starts its own `serve` as the same agent. Only one
can own the agent's chat, so the first holds it and every later one goes to standby: its memory tools work, but it
starts no chat and prints `another serve already holds this agent's chat (started <time>, pid N); this one will not
run chat.` `vta-agent-memory status` shows the holder as `chatHeldBy`. A holder that dies releases the chat at once;
a standby `serve` asks again every 10 seconds and takes it over, starting the chat, rooms and headless turns (its
model keeps the tool list it started with, so restart that session to get `reply` and `inbox` back), and a `serve`
started later takes it too.

To have chat in exactly the session you want, install the plugin at project scope in one folder instead of user scope:

```bash
cd ~/path/to/the-one-folder
claude plugin marketplace add OpenVTC/vta-agent-memory
claude plugin install vta-agent-memory@vta-agent-memory --scope project
claude --dangerously-load-development-channels plugin:vta-agent-memory@vta-agent-memory
```

If you already installed at user scope, remove that first: `claude plugin uninstall vta-agent-memory@vta-agent-memory
--scope user`.

### Enrol this machine

Two phases, because **the machine holding your memories should not also hold an
operator credential** — and because the identity you paste into a ticket should
stop working once it has been used.

```bash
bin/vta-agent-memory init --vta-did did:webvh:… --context agent-memory
```

```
This machine minted a temporary identity and needs it authorized.

  temp DID    did:key:z6Mkoqb2y3jbu6zoPDBoYGzA4j34JwsnToSUNqBgh9W7VebT
  vta         did:webvh:…
  context     agent-memory

Run these wherever you hold VTA admin — it does not have to be this machine:

  pnm contexts create --id agent-memory --name agent-memory    # skip if it exists
  pnm acl create --did did:key:z6Mkoqb… --role application --capabilities memory-read,memory-write,room-present,room-open --contexts agent-memory --purposes personalisation --label vta-agent-memory

Then, back here:

  vta-agent-memory connect

The temporary DID above is rotated away on that first connect, so it stops
being an authenticator once it has done its job.
```

That last line is the point. This is the same
**ephemeral `did:key` → ACL grant → auto-rotate on first connect** flow the
mediator, PNM and the DID-hosting services use, driven through the shared
`vti_secrets::IntegrationOnboarding` helper rather than reinvented:

- **`init` needs no credential.** It mints a throwaway key, parks it in the
  session store, and prints the grant. Nothing authenticated is called.
- **The grant runs anywhere** — another laptop, CI, a colleague reading it off a
  ticket.
- **`connect` rotates.** On the first successful authentication the session
  store atomically swaps the throwaway key for a fresh one, mirrors the ACL
  entry onto the new DID, and drops the temp one. The DID that travelled through
  a low-trust channel is no longer live.
- **No private key is ever written to this tool's config.** It lives in the
  session backend — the OS keyring, normally — and the config records only which
  session to open.

`connect` then proves the rotated identity can actually read the context before
writing anything.

### Or, if you hold admin on this machine

```bash
bin/vta-agent-memory setup              # your default `pnm` VTA
bin/vta-agent-memory setup --vta did:webvh:…   # a specific one, by DID
```

`setup` does both phases at once, making the grant itself through your `pnm`
login. It runs the **same** onboarding and the same rotation — the convenience
path is not the less safe one. It does need an operator credential *here*,
though, so prefer `init` + `connect` anywhere that matters. `--vta` also accepts the local `pnm`
name, but prefer the DID: a `pnm` name is a nickname chosen on one machine and
means nothing on any other.

Check it any time:

```bash
bin/vta-agent-memory doctor
vta-agent-memory hcp connect --await-fetch [--from-site] [--label NAME] [--mediator-did DID]   # one scan, the VTA fetching (needs the `hcp` feature)
```

`hcp connect --await-fetch` is the one-scan way to get an HCP grant without naming a VTA. It shows one code (a link and
a QR) that names this agent, and your phone asks your VTA to fetch the grant request from the agent; once you approve
it on the phone (it shows a match number), the grant is pushed to the agent and used as any grant is. The code
expires after 10 minutes at most (exit status 4 if nothing was fetched); if the request is declined or the approval
lapses, the command ends as not approved ("held"). It does not combine with `--vta-did` or `--await-vta`, and
`hcp ask` does not take it. The agent signs in on its mediator under a fresh `did:peer` that is made for the run and
never stored; the mediator is the one `--mediator-did` names or the configured VTA's DID document names, so one of
the two must be available. It needs a VTA that supports `hcp/grants/fetch-request` and a Keyring that reads the code.

```
config      ~/.config/vta-agent-memory/config.json
vta         did:webvh:abc:vta.example.com:mine
context     my-project
identity    dedicated agent did:key
transport   Didcomm
memories    12
```

### Prerequisites

For `init` + `connect`: the VTA's DID, a trust context, and somebody who can run
one `pnm acl create`. Nothing else — no `pnm` on this machine.

For `setup`: a VTA you have already logged into with `pnm` **here**. It reads
`pnm`'s own config (`dirs::config_dir()/pnm` — `~/Library/Application Support/pnm`
on macOS, not `~/.config`) and reuses that login's keyring session. If
`pnm auth status` works, so will this.

## What setup does

Everything rides a flow the VTI stack already has:

| Step | Existing asset |
|---|---|
| Mint, park, rotate | `vti_secrets::IntegrationOnboarding` — the flow the mediator, PNM and DID-hosting share |
| Find its way in | `resolve_vta_endpoint` against the VTA's DID document |
| Authorize it | `acl/create`, role `application`, scoped to one context |
| Hold the key | the SDK session store (OS keyring), never this tool's config |
| Prove it | a real `vta/memory/list/0.3` **as the rotated identity** |

`setup` additionally uses `pnm`'s config and keyring session to find the VTA and
make the grant without a second person.

Nothing is written to disk until that last step passes. A config that has never
been exercised is a config that fails later, in a hook, with nobody watching.

By default setup mints a **dedicated `did:key`** whose ACL entry names exactly
one context and the least-privileged role that can reach memory. That is the
point: the memory service is not you. Revoke it with

```bash
pnm acl delete --did <the agent DID setup printed>
```

`--use-session` skips the minting and reuses your own login instead. It stores no
key, but the memory service then inherits your whole reach, and revoking it means
revoking your login. For that reason the MCP server, the `SessionStart` hook and
the `recall`/`list`/`forget`/`doctor` commands **refuse a config written this
way** unless `VTA_AGENT_MEMORY_ALLOW_OPERATOR_LOGIN=1` is set in the environment
they run in (for the plugin, the environment Claude Code is started from). The
default dedicated agent needs no such setting.

Reach for it when the VTA advertises no DIDComm mediator — a REST-only VTA — the
one case where a `did:key` agent has no way in. If that VTA has a mediator that
simply isn't in its DID document (a `did:key` VTA, an airgapped one), the better
fix is to tell `pnm` about it once:

```toml
# ~/.config/pnm/config.toml
[vtas.mine]
mediator_did = "did:web:mediator.example.com"
```

Setup prefers what `pnm` was configured with over DID-document discovery,
precisely because discovery cannot find the deployments that need it.

**Online only.** There is no offline/air-gapped setup path.

## Transports

None of this code is transport-aware. `VtaClient::memory_{put,list,delete}` go
through the generic Trust-Task dispatcher, which selects **TSP > DIDComm > REST**
from what your DID document and the VTA's both advertise. `doctor` prints which
one you ended up on.

## Design notes worth knowing

**Retrieval happens on this side of the wire.** `memory/list/0.3` pages a
context in key order and narrows by key prefix, but does not search. So:

- Keys are structured `<type>/<slug>`, which lets a type filter run on the raw
  key before any record is decoded.
- Records carry a one-line `description`, and recall ranks and returns
  **descriptions, not bodies**. Bodies come back only from `memory_get`. A memory
  service that pastes every body into the context window has made the session
  worse.
- Ranking is weighted whole-word matching (name 4, description 2, body 1), with
  plurals folded to their singular and a short list of English stopwords
  dropped from the query — so "run" does not match "runner", and "what is the"
  matches nothing. Crude
  and predictable, chosen over embeddings because the VTA offers no vector index
  and a scoring function nobody can predict is worse than one everybody can.
- Relevance is then weighted by **basis** — what kind of claim the memory is:
  `declared` (the user said it) and evidenced `verified` count fully, `observed`
  0.9, `unstated` (pre-provenance records) 0.8, `inferred` and evidence-less
  `verified` 0.6. A nudge, not an override: a strong match on an inference still
  beats a passing mention of a statement. `confidence` is shown but never ranked
  on — two authors' estimates are not on one scale. The vocabulary (`basis`,
  `confidence`, `evidence`) is the one Data Rooms publish, so a record moved
  between memory and a room keeps its meaning.

Cost is a full read of the context per recall. Fine at the hundreds of memories a
person accumulates. If that stops being true, the fix is upstream — a
`vta/memory/query` with a prefix and a cursor — and it starts with a spec PR in
`trustoverip/dtgwg-trust-tasks-tf`, because the VTA's dispatcher refuses URIs the
published registry has no schema for.

**What a save can hold, and how much of it a session gets.** A memory is a note,
not a document: `memory_save` refuses a name over 120 characters, a description
over 300, a body over 16 KiB, more than 32 links, or a link over 120 characters.
`memory_list` returns one page — 50 by default, at most 200 — with `total` and a
`nextOffset` for the next one. The `SessionStart` hook caps what it injects at
32 KiB and says inside the fence when it had to truncate, because that text lands
in the context before the user has typed anything. The limits are checked where a
record comes in, never on decode, so a memory stored before they existed — or by
another tool — stays readable and forgettable.

**Every memory names its author, and the VTA is not trusted to keep it honest.**
A trust context can be granted to several DIDs — other devices, other agents —
and the VTA stores whatever any of them puts. So each record is signed by the
writer's own `did:key` (a Data Integrity proof, the same primitive Data Rooms put
on a sealed record body), naming its `author` and the `(contextId, key)` it was
written to. Every read checks it. A record that was edited after signing, copied
to another key or context, or claims an author other than its signer is
**refused**: it is not returned as memory, and recall, list and the session-start
hook name it and say why. Records from before signing (v1) still read, marked
`unattributed`; a v2 record with its signature stripped is refused rather than
downgraded. Verification is `did:key`-only and does no network I/O, so a stored
record cannot make recall fetch anything. `doctor` shows the DID this machine
signs as.

**Nothing a save replaces is lost, and two writers cannot silently overwrite
each other.** A save reads the current version, copies it verbatim — still signed
by its own author — to `archive/<type>/<slug>/v<n>` (outside every type prefix, so
recall never sees it; at most five per memory), and then writes **conditionally**
on the version it read. A writer that got in first wins, and the losing save
comes back as `saved: false` with the winner, not as an overwrite. A caller that
read a memory earlier passes that `version` as `expectedVersion`. Memories also
have a lifecycle — `active`, `deprecated`, `disputed` (both recalled lower, with a
reason) or `retracted` (a tombstone that never recalls) — plus `validUntil`
(recall drops it after) and `reviewAfter` (recall flags it `stale`). Retract is
the "this was wrong" path; `forget` is still the hard delete, and takes the
history with it.

**Recall reaches the Data Rooms you belong to, read-only.** `vta-agent-memory
rooms add --room <did> --host <did> [--member <did>] [--label L]` adds a room for
recall to search. Your VTA presents a room's credentials only for a member persona
in a context the memory agent's grant covers, so grant that persona's context too
(`pnm acl update <agent DID> --contexts <memory context>,<persona's context>`).
The room's credentials can be held under a *parent* of the persona's context; if
the persona's own context is not enough, grant the parent.
Pick a personal persona as `--member`, never the VTA's or a community's own DID,
which would hand the agent their contexts. `doctor` reads each room and prints
this command when the grant is missing.
`memory_recall` then searches personal memory and those rooms together and ranks
them on one scale. Every result says where it came from (`source`), who wrote it,
its status and its basis. A sealed room record's in-body signature is checked
the same way `pnm rooms read` checks it: the signature must hold, the author must
be the signer, the record must be at the room, key and version it was signed for,
and the author must match the one the host recorded. A record that fails any of
these is left out and reported in `refused`. An open room's records carry no such
signature and are marked `hostReported`. Deprecated room records rank lower;
retracted and expired ones are left out. A room that can't be read is listed as
`unavailable`, and recall carries on without it. `sources` narrows where recall
looks. Recall never writes to a room. The session-start hook still reads
personal memory only, so starting a session never waits on a room's host.

**Memories can leave the VTA without losing who wrote them.** `export` writes a
signed bundle of a context's memories — optionally narrowed by `--type`,
`--basis` or `--status` — with each record's own author signature intact and the
exporter's signature over the whole. `import` checks both and refuses a bundle
that fails either, whole. An imported memory is signed by the importer for where
it now is and carries the original, so it is still attributed to whoever first
wrote it. The format is documented in [`docs/memory-bundle.md`](docs/memory-bundle.md)
for readers that are not this crate.

**Memory is not application state.** "Forget everything" has to stay a safe thing
for a user to ask, which it stops being the moment account state lives here. The
VTA's `vta/app-state/*/1.0` family — versioned, namespaced, with a change feed —
is where that belongs.

**Memory is not a secret store.** The VTA has a secrets vault and a credential
vault, gated on different capabilities on purpose.

## Commands

```
vta-agent-memory setup [--vta <did:… | pnm-name>] [--context <id>] [--use-session] [--force]
vta-agent-memory serve                       # MCP over stdio (the default)
vta-agent-memory serve --room                # the room-only session's server: room_inbox and room_reply only
vta-agent-memory serve --no-channel          # for an MCP host other than Claude Code: nothing pushed; poll `inbox`, answer with `reply`
vta-agent-memory status                      # what this machine's agent-connect state is, and which serve holds the chat (`chatHeldBy`)
vta-agent-memory daemon [--turn-timeout S] -- <turn command> [args]   # headless: each message from Keyring is one turn
vta-agent-memory daemon --provider NAME [--model M]   # headless, with a model CLI as the turn: claude, codex, ollama, llm
vta-agent-memory pair [--force | --name NAME]  # with a pairing already working for this VTA, stops unless --force (replace it; the old entry is removed on the VTA once the new one is confirmed) or a new --name (a second agent)
vta-agent-memory pair --notice-file FILE     # also write the pairing link and its outcome to FILE (owner-only), for a headless host
vta-agent-memory room-session [--print] [--share-login | --no-share-login] [-- <claude args>]   # the room-only session, by hand (optional: serve answers rooms in the background)
vta-agent-memory recall [--query Q] [--type T] [--limit N] [--full] [--format text|json]
vta-agent-memory list [--type T]
vta-agent-memory forget <key>
vta-agent-memory export [--out FILE] [--type T] [--basis B] [--status S]
vta-agent-memory import FILE|- [--replace] [--dry-run] [--type T] [--basis B] [--status S]
vta-agent-memory rooms add --room DID --host DID [--member DID] [--label L] | remove ROOM | list
vta-agent-memory doctor
```

`room-session` starts a second Claude Code session that answers the owner's mentions in rooms, and nothing else: no
memory tools, no memories loaded, room events only. **It signs in on its own.** It has a Claude Code configuration
folder of its own, so its first run asks you to log in. A sign-in held in your environment (an `ANTHROPIC_*` key or
an OAuth token variable) is not passed to it, unless you add `--share-login`: then `CLAUDE_CODE_OAUTH_TOKEN` (make one
with `claude setup-token`) or `ANTHROPIC_API_KEY` is passed from your shell, so there is no second login, and the room
session's use is billed to that account. Only the credential is passed; the room session keeps its own configuration
folder, so your CLAUDE.md, plugins, hooks and history stay out. The token is never printed, `--print` included.
`--print` shows the command, starting with `env -i`, without running it. With an API key, Claude Code may keep a short
part of it in the room session's own configuration folder, separate from yours.

**Room mentions are answered in the background.** While a paired agent has rooms, its `serve` (the plugin, started
with your Claude Code session) answers each new room mention with one headless turn: `claude -p` with the room
session's isolation (the room server alone and without its channel, no built-in tool, only `room_inbox` and
`room_reply` allowed, the hook gate, its own configuration folder and a cleared environment). One turn runs at a time
and is stopped after three minutes. So you need no second terminal; `room-session` stays available, and while it runs
no turn is started. A turn signs in with the room session folder's own login (run `room-session` once and log in), or
with your own credential once you chose `--share-login`, which is remembered (it holds no credential) until
`--no-share-login`. Turns are billed to that account. A turn that does not answer (not signed in, say) is tried again
after five minutes, and the log says why once. **At most 12 turns start in any hour**, counted across restarts
(`room-session/turn-starts.json`); set `VTA_AGENT_MEMORY_ROOM_TURNS_PER_HOUR` in the shell Claude Code starts from to
change it. Past the cap, mentions wait in the room inbox, are answered once the oldest turn of the hour ages out, and
the log says so once. A room session started by hand waits for a turn already running to end, and a turn running when
one starts is ended. An ended turn loses no mention: in a turn a room line passes only once its reply is queued (and
the rest once the turn ends cleanly), so whatever it had not answered is shown to the next one; a reply it had already
queued is written once, and answering it again is refused. A line that every turn shown it ends on without answering is
passed over after three such turns, with one log line naming its room and number (never its text), so one line cannot
use up the hour's turns; a turn that never read it, one not signed in say, does not count against it.

**What a room answer sees, and what reaches your model provider.** By default a room turn gets your mention alone: its
text goes to your model provider, and nothing else of the room does. In a room where you turned on **"Read recent
posts here"** for this agent in Keyring (off by default, set room by room; Keyring tells the room's members with a
notice first), your mention also comes with the room's recent posts: at most 20, each cut to 1000 characters, at most
12 KiB of their text in all, each fenced as an earlier message for context only, with who wrote it and when. The fixed
words around each post (the fence's preamble and delimiters, and the line naming its author and time) are not counted
in the 12 KiB: they add at most 1 KiB per post besides the author's DID and the time. The posts are yours and other
members', other members' mentions of the agent among them; the agent's own earlier replies are not included, and
neither are reactions, members' name records or Keyring's notices. So in that room **every member's recent posts go to
your model provider with each of your mentions**, whatever "Answers other people" says; that setting decides only
whether the agent acts on another member's mention. The earlier posts are added when the agent is shown your mention, not when it is queued, so a mention
waiting when you turn the room off is answered alone. The window holds only posts read after you turned it on (the
room's earlier history is never read back) and is kept owner-only in `connect-room-recent.json` beside the
configuration. It is dropped whenever the room is: when you turn it off or withdraw the room, when you pair again, and
when the room is no longer offered for any other reason (the next pass of the room reader drops it); the file goes
when no window is left. These are room posts, never your memories: the room session still has no memory tool.

`daemon` runs a paired agent with no terminal and no MCP host (agent connect step 7.19). It owns the agent's
mediator session as `serve` does, so run one or the other for an agent, never both. Each message from your Keyring
that the sender gate accepts becomes one turn of the **turn command**: any program that runs one model turn. It reads
one JSON line on stdin (`kind`, `senderRole`, `fromDid`, `content`, the fenced message, and `instructions`) and writes
its answer on stdout. A non-empty answer to your own chat message goes back to your Keyring, as the `reply` tool
would send it. The daemon contains no model SDK and reads no sign-in; the turn command brings its own. Each message
is handed on at most once: a turn that fails, or runs past `--turn-timeout` (300 s by default), is logged and not
run again. A turn command cannot have its tools denied, so another room member's mention is never handed to it, even
with "Answers other people" on. Rooms are not read by the daemon. To keep it running across logouts and reboots, run
it under a service manager, for example a systemd user unit with
`ExecStart=/path/to/vta-agent-memory daemon -- /path/to/turn-command` and `Restart=on-failure` (with
`loginctl enable-linger`). To pair a headless host, run `pair --notice-file FILE` there and read the link from FILE;
the approval stays on your phone.

`daemon --provider NAME` runs a model CLI in print mode as the turn command, in place of one you write (agent connect
step 7.25): `claude` (`claude -p`), `codex` (`codex exec -`), `ollama` (`ollama run MODEL`, which needs `--model`) or
`llm` (`llm -m MODEL`). The CLI must be on `PATH` and signed in on its own. It reads the message as a plain prompt on
stdin and its stdout is the answer. Which hosts and providers pass the conformance suite, offline and live, and on
which versions, is recorded in [`docs/host-matrix.md`](docs/host-matrix.md).

With `--provider claude` or `--provider codex`, the turn has the memory tools (`memory_recall`, `memory_save`, ...) and nothing else of the
plugin. The daemon serves them itself, over its own session, on a socket in `daemon-turn/` beside the config that only
you can open, and runs `claude` with `--strict-mcp-config` and a generated MCP configuration naming one server,
`vta-memory`, whose process (`memory-bridge`) only copies bytes to that socket. So the turn never starts the plugin's
`serve`, which would open a second mediator socket for the agent and take the daemon's over, and the plugin's
`SessionStart` recall is skipped for it (`VTA_AGENT_MEMORY_ROLE=daemon-turn`). This needs a unix socket. Codex has no
MCP configuration flag, so `codex exec` is run with `--ignore-user-config` (none of your own MCP servers; its
sign-in is kept), `-s read-only`, its web search, connected apps, sub-agents and other built-in extras turned off
(its read-only shell stays), and the same server given in line as `-c mcp_servers.vta-memory.*` overrides, its
tools approved ahead. The `ollama` and `llm` providers have no such route, so their turns run without the memory
tools, and the daemon logs a warning at start. `reply` and `inbox` are not offered to a turn: its stdout is the reply.

`vta-agent-memory instructions [--inbox|--channel]` prints the instructions the MCP server gives its host, for a host
that ignores server instructions: append them to its own `AGENTS.md`. It connects to nothing.

`recall --format json` emits the `hookSpecificOutput.additionalContext` envelope
Claude Code reads from a `SessionStart` hook. That is why this is a CLI as well
as an MCP server: hooks are shell commands, not MCP calls.

## Configuration

`dirs::config_dir()/vta-agent-memory/config.json` (override with
`$VTA_AGENT_MEMORY_CONFIG`), written `0600`. It holds **no key material** — the
key lives in the session store — only which session to open:

```jsonc
{
  "version": 1,
  "contextId": "agent-memory",
  "identity": {
    "serviceName": "vta-agent-memory",
    "sessionKey": "agent:agent-memory",
    "sessionsDir": "…/vta-agent-memory",
    "vtaDid": "did:webvh:…",
    "operatorLogin": false
  },
  "recallLimit": 8
}
```

### Purpose of use

Every memory operation names the purpose the assistant will use what it reads
for, and the VTA holds it to the purposes the agent's access entry grants and
records it with the read (VTI-ACL-100 – 110). The default is
`personalisation`: adapting the assistant's help to you — preferences, context
carried between sessions — which is what recalling your memories is for.
`setup` and `init` grant exactly that purpose, rather than `any`.

To name another, set `"purpose"` in the config (or `$VTA_AGENT_MEMORY_PURPOSE`
for one process). It must be one the entry grants; a purpose it does not grant
is refused before anything is read or written, and the error names the fix:

```bash
pnm acl update <agent DID> --purposes personalisation,taskExecution
```

An entry created before this release grants `any`, under which
`personalisation` is served without a change.

## When the VTA is unreachable

The plugin does not disappear. The MCP server starts without contacting the VTA
and connects on the first memory call, so:

- The nine tools are always present, and a failure comes back as a tool error the
  model can relay — "run `vta-agent-memory setup`" rather than silence.
- `memory_context` answers *without* connecting, so you can still ask which VTA
  and context you are pointed at while it is down.
- Failures are not latched: a VTA that comes back is picked up on the next call,
  and `setup` run mid-session takes effect without a restart.
- The `SessionStart` hook stays quiet and exits 0, so a session never fails to
  start because memory was unavailable.

A session that never touches memory never opens a mediator socket at all.

## Tests

```bash
cargo test
```

`tests/mcp_starts_without_a_vta.rs` drives the real binary over stdio with no
config at all, asserting it completes an MCP handshake, offers all nine tools, and
returns an actionable error from a tool call. That is a property about process
lifetime, so it can only be observed by running the thing.

`tests/eval.rs` is the memory quality evaluation: 18 scripted multi-session
scenarios — precision, staleness, contradiction, minimisation, repairability,
poisoning — replayed against the real store and scored (precision, recall, MRR,
repair operations). `cargo test --test eval` prints the report; CI puts it in the
job summary. See `tests/eval/README.md`.

`tests/memory_roundtrip.rs` runs the real `VtaClient::memory_*` bodies through
the SDK's in-process loopback transport into a fake keyspace with the VTA's own
storage semantics — upsert on `(contextId, key)`, whole-context `list`,
`not found` on an absent delete. No VTA, no mediator, no socket, but the
payloads asserted on are the ones that ship. Framing (TSP sealing, DIDComm
authcrypt, mediator routing) sits below that point and needs a live VTA.

## Relationship to `vta-mcp`

`vta-mcp` (in the VTI workspace) bridges the VTA's whole management console to
MCP, and its generic `vta_call` tool can already reach `vta/memory/*`. This is
not a smaller copy of it — it is the memory product: tools shaped like
remembering rather than like a key/value store, plus the retrieval, skill, and
hook layers that the raw Trust Tasks have no opinion about.

Both share one connect ladder, `vta_sdk::agent_connect::AgentConnect` — did:webvh
bundle, scoped did:key, bearer token, `pnm` session — so the two agree about how
an agent-side bridge gets in.

## Licence

Apache-2.0.
