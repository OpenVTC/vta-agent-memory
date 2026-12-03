# Keeping what is queued for the agent across a connect

`serve` connects the agent's own mediator session (`vta-sdk`'s `DIDCommSession`). Every such connect first lists the
agent DID's mediator inbox and **deletes all of it** (`finish_connect`, "Flush stale messages from the inbox"), before
the websocket is enabled, so the live stream never carries those messages. For a CLI that connects per command that is
tidy; for the long-lived owner session it is the agent's own mail: the owner's introduction, the VDC grant, settings,
room offers and chats sent while `serve` was not connected. It happens at every connect: `serve` start, each rebuild of
a session that dropped, and the reopen after a pairing changed on disk.

## What the plugin does

Immediately before each connect, `run_reconnecting` calls `SessionSource::keep_queued`. The real one
(`connect::prefetch`) signs in on the mediator over REST as the agent's DID (no websocket, so it does not take the
mediator's one-socket-per-DID slot), reads the queue with `fetch_messages` and `DoNotDelete`, unpacks each message to
the same plaintext JSON the live stream's `receive_next` yields, and hands it to the owner's `InboundSink`. The flush
that follows deletes copies the owner already has.

- `start_id` is exclusive in the mediator's stores, and `msg` is the packed message (it is what the mediator's own
  websocket redelivery sends), so paging by `receive_id` is exact. A message that will not unpack is skipped.
- **Best effort.** A failed sign-in or fetch, a timeout, or an empty inbox never blocks the connect. The whole step is
  bounded by 10 seconds (plus a 5 second close). Only the stage and the error's name are logged, never message bodies.
  At most 500 messages are read; the rest is flushed as before.
- **Duplicates.** The inbox's seen-id store (shared with the introduction check) refuses a second copy of a message, so
  a message the prefetch kept and the live stream or a later rebuild delivers again takes effect once. A repeated
  message id within one pass is also handed on once.
- A grant's acceptance and other replies the owner queues while handling prefetched messages go out after the session
  connects, with the owner's other outgoing messages.

## What it does not fix

A message that lands between the prefetch's fetch and the SDK's list call (a second or two, with the VTA connect in
between) is still deleted unread. The introduction has the phone's five-minute resend; a chat or a room offer in that
window is lost. An sdk connect option that skips the flush would remove the race (default on, so CLI callers are
unchanged). Until then the plugin keeps the window small by reading the queue as late as it can.

## Checking it live

This needs a paired phone and the mediator, so the tests here use a fake queue. To check: pair, stop `serve`, send the
introduction and a chat from the phone, start `serve`, and expect `inbox prefetch: kept messages queued before the
session connected` (with a count) followed by the introduction and the chat being processed, with no wait for the
phone's resend. Restart `serve` again: the same messages are read again and nothing is kept twice (the log shows the
count but no second `inbox: kept` line for the same message). Kill the session (or drop the network) and send a message
meanwhile: it is kept at the rebuild.
