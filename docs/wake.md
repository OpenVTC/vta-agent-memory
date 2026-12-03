# Waking the owner's phone after a chat reply

A chat reply waits in Keyring's chat inbox at the owner's mediator until the phone connects. With the phone locked,
nothing shows. When the phone has left a push handle with its mediator (`messaging/wake/set/0.1`), the plugin asks
that mediator to ring it after each chat reply, with `messaging/wake/request/0.1`.

- **Request.** `{ addressee: <Keyring chat DID>, msgIds: [<stored id>], urgency: "interactive" }`, issued by the
  agent's DID to the owner's mediator, signed (`proofPurpose: authentication`). No content, no reason.
- **Stored id.** The sha256 (hex) of the exact bytes the forward attached. The mediator uses it only when they are
  attached as `data.base64`. The SDK's one-way send returns no id, so with waking on the reply is packed and forwarded
  by the plugin on a REST-only ATM of the agent's DID (no websocket, so it does not take the session's slot); the
  usual send is the fallback if that route fails.
- **Best effort.** The mediator always answers `{}`; refusals and failures are ignored. The request is sent after the
  reply, in the background, and never delays it.
- **Coalescing.** At most one request per chat DID per `MIN_INTERVAL` (60 s) in `src/connect/wake.rs`, on top of the
  mediator's own limits.
- **Not covered.** Room replies go to the room host, not through the mediator, and have no stored id.
- **Switch.** On by default. `VTA_AGENT_MEMORY_WAKE=off` (or `0`, `false`, `no`) sends replies the usual way and
  asks for nothing.
- **Logs.** Debug lines name the stage and the outcome only (`wake-send`, `wake-request`).

Needs a mediator whose wake processor is on and a phone that gave its handle; otherwise the reply is delivered as
before and the phone collects it when it opens.
