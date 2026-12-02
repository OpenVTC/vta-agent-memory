---
description: Pair this agent with the user's Keyring phone
argument-hint: [optional: what to ask for, e.g. "read and write memories"]
---

Pair this agent with the user's Keyring phone: $ARGUMENTS

Pairing is something the user does, on their own phone, so you start it and they
finish it. Tell them that first, in one sentence.

Run `vta-agent-memory pair` in the user's terminal, where they can see it: it
prints a QR code and a link, then waits up to five minutes for the phone. The
user scans the code with Keyring, and this terminal shows a six-digit number
that they type on their phone. Only they see that number, on their terminal,
and it never goes to a tool's output, so never run `pair` somewhere the user
cannot see the screen (it refuses when there is no terminal), and never repeat
the number or copy the link into a message to anyone: the link names this
agent's temporary identity, and whoever scans it and types the number decides
what this agent may do.

- Nothing else is needed. The phone names the VTA and the administrator key
  that grants access, the terminal shows both once the number matches, and the
  VTA's own record of who made the grant is checked against the administrator
  the phone named. Do not ask the user for DIDs.
- A machine that is already paired keeps that VTA and administrator. A new
  pairing must name the same ones. If the user wants to change them, say so
  plainly and run `pair --force` only when they agree: it still needs the
  number, and it prints the pin it replaces.
- `--vta-did <DID>` and `--granter-did <DID>` are optional checks, for a user who
  wants the pairing to refuse any other VTA or administrator before it goes
  further. They never replace the phone's answer.
- If they asked for particular access, pass it as a starting choice the phone
  shows them: `--capability memory-read`, `--capability memory-write`,
  `--purpose personalisation`, `--purpose taskExecution`. They can change it on
  the phone; what they approve there is what this agent gets.
- On a host with no terminal for the user (a headless machine), they can run
  `pair --notice-file <path>` themselves: the link, then the number, are written
  to that file, readable by them alone.
- If the terminal has a light background, add `--light-terminal` so the code
  scans.

When it prints "Approved", the pairing is granted. If it says the code expired,
that the number was wrong, that the mediator does not let this key send, or that
a pairing is already under way, say so plainly and offer to run it again
(`--force` starts over, and only when the user agrees). A wrong number ends that
code: run `pair` again for a new one. Pairing contacts only the VTA the phone
names, and refuses one that differs from a pin on this machine; tell the user
that, and do not work around it.
