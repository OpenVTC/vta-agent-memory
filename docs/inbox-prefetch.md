# Keeping what is queued for the agent across a connect

`vta-sdk`'s `DIDCommSession` connect used to list the connecting DID's mediator inbox and **delete all of it** before
the websocket was enabled, so the live stream never carried those messages. For a CLI that connects per command that is
tidy; for the agent's long-lived owner session it is its own mail: the owner's introduction, the VDC grant, settings,
room offers and chats sent while `serve` was not connected. It happened at every connect: `serve` start, each rebuild
of a session that dropped, and the reopen after a pairing changed on disk.

## What the plugin does

`vta-sdk` 0.103 has `ConnectOptions` (VTI #3015). The default still flushes; `AgentConnect::keep_inbox()` does not.
The plugin's `serve` (when it owns the agent's chat, i.e. is paired and holds the chat lock) and the headless daemon
set `LazyStore::keep_inbox()` before the owner connects, and the store then connects with
`Config::to_agent_connect_keeping_inbox()`. A standby `serve`, `recall`, `doctor` and the other CLI commands keep the
default flush: nothing there would read what the stream delivers.

With the flush off nothing is deleted at connect. Turning live delivery on makes the mediator deliver what is queued,
through the same stream as everything after it, into the owner's receive loop. The SDK's dispatcher deletes each
message once, as it hands it to the session's subscriber.

The earlier workaround (a REST read of the queue before each connect, `keep_queued`) is removed: it left a window
between its read and the SDK's flush in which a message was deleted unread, it cost a second mediator sign-in at every
connect, and with the option it has nothing left to do. `connect::prefetch` keeps only the REST sign-in the wake
check uses.

## Duplicates

The inbox's seen-id store (shared with the introduction check) refuses a second copy of a message, so a message the
stream delivers again (a redelivery after a drop, a later rebuild) takes effect once. `tests/connect_keep_inbox.rs`
holds that for an introduction and a chat. A reply to a request an earlier run made, which no waiter expects, also
arrives as unsolicited inbound (the SDK's note); the owner dispatches by message type, so a type it does not act on is dropped.

## What it does not fix

The mediator copy is deleted when the SDK hands the message to the session's in-memory subscriber queue, **not** when
the plugin has handled it. The SDK's inbox store is in memory, so if the process dies after that and before the owner
has verified and written the message (the seen-id store and the chat inbox), the message is gone: the mediator no
longer has it and nothing redelivers it. The window is the time a message waits in that queue (up to 256 are held)
plus the owner's handling of those before it; a backlog arrives as a burst, so it is longest right after connect, in
the seconds the owner takes to verify each document. The old pre-read persisted the backlog before the flush, so for
a crash in that window it was safer; the introduction still has the phone's five-minute resend, a chat or room offer
does not. Closing this needs a durable inbox store or a deferred ack in the SDK.

## Checking it live

This needs a paired phone and a VTA and mediator built from vta-sdk 0.103 or later; a mediator
at an older version is fine, the change is client side, but the plugin binary must be built with the new SDK. To
check: pair, stop `serve`, send the introduction and a chat from the phone, start `serve`, and expect both to be
processed with no wait for the phone's resend and no `flushing stale queued messages from inbox` line in the log.
Restart `serve` again: nothing is kept twice. Kill the session (or drop the network) and send a message meanwhile: it
arrives at the rebuild.

## Commands, hooks and tools that do not own the chat

Only the session that owns the agent's chat (`serve` holding the chat lock, the headless daemon) opens the mediator
session that keeps the inbox. The `recall` SessionStart hook connects over REST only (`Config::connect_rest_only`) and
never opens a mediator session; if REST is unavailable it starts without memory. Everything else that only needs the
VTA's memory API (`list`, `forget`, `export`, `import`, `doctor`, the check at the end of `setup`, a standby `serve`,
the room and turn sessions) connects through `Config::connect_without_mailbox`. For a paired agent that is over REST
only too; when the VTA cannot be reached over REST it fails with an error saying to use memory from the session that
holds the chat. There is no mediator fallback: one that flushes deletes the owner's queued messages, and one that
keeps the inbox turns live delivery on, so the mediator hands them to a process that drops them (and takes the chat's
one socket per DID). A memory agent that is not paired connects as the SDK chooses, as it always did. None of them
uses the connect that lists the mailbox and removes what it finds (`tests/mailbox_left_alone.rs` checks the source
for it).
