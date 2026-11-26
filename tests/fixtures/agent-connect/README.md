# Agent connect fixtures

`links-scopes.json` is copied unchanged from the Keyring wallet repository
(`berkmancenter/keyring-wallet`, `tsp-reference/ref-25-agent-pairing/fixtures/links-scopes.json`,
at commit `aaf1a5063`, wallet pull request #1067): the fallback pairing link's byte length for each scope an agent
can ask for, measured by that repository's reference rung for a 56-byte `did:key`, a 22-character request id and a
10-digit deadline. This crate's link builder is held to the same bytes, so the two encoders cannot drift.

`control-messages.json` is copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/control-messages.json`, wallet pull request #1074, commit
`5eb63c870`; draft until the plan owner's own confirmation). It is generated there by
`scripts/agent-connect/control_message_vectors.py`, independent of both sides. `tests/connect_vectors_verify_upstream.rs`
runs this crate's own Trust Task proof verifier (`vta-sdk`'s) over it: the second party to the proof construction.
