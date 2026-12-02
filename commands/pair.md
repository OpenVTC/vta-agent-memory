---
description: Pair this agent with the user's Keyring phone
argument-hint: [optional: what to ask for, e.g. "read and write memories"]
---

Pair this agent with the user's Keyring phone: $ARGUMENTS

Pairing is something the user does, on their own phone, so you start it and they
finish it. Tell them that first, in one sentence.

Run `vta-agent-memory pair` in the user's terminal, where they can see it: it
prints a QR code and a link, then waits up to five minutes for their approval on
the phone. Never run it somewhere the user cannot see the code, and never copy
the link into a message to anyone: the link names this agent's temporary
identity, and whoever approves it decides what this agent may do.

- If this machine has no memory configuration yet, the command needs the user's
  VTA: pass `--vta-did <their VTA's DID>`, and the user types it again when asked.
  Ask them for it; do not guess or look it up somewhere else.
- Pass `--granter-did <the DID of the administrator key on their phone>` as well.
  Keyring's introduction, which tells this agent who its owner is and where to
  chat, is accepted only from the key that granted this agent's access, and no
  answer from the VTA names that key yet, so without this flag every
  introduction is refused and the agent cannot chat with the phone. Ask the user
  for the DID; do not guess, look it up, or take one from anywhere but them. If
  they cannot give it, run `pair` without it, say plainly that Keyring's
  introduction will be refused until they pair again (`--force`) with it, and do
  not describe the pairing as complete.
- If they asked for particular access, pass it as a starting choice the phone
  shows them: `--capability memory-read`, `--capability memory-write`,
  `--purpose personalisation`, `--purpose taskExecution`. They can change it on
  the phone; what they approve there is what this agent gets.
- If the terminal has a light background, add `--light-terminal` so the code
  scans.

When it prints "Approved", the pairing is granted. If it says the link expired,
or that a pairing is already under way, say so plainly and offer to run it again
(`--force` starts over, and only when the user agrees). Pairing contacts only the
user's own VTA; if the command refuses because the VTA differs from the
configured one, tell them that, and do not work around it.
