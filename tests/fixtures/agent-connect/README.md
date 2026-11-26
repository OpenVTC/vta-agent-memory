# Agent connect fixtures

`links-scopes.json` is copied unchanged from the Keyring wallet repository
(`berkmancenter/keyring-wallet`, `tsp-reference/ref-25-agent-pairing/fixtures/links-scopes.json`,
at commit `aaf1a5063`, wallet pull request #1067): the fallback pairing link's byte length for each scope an agent
can ask for, measured by that repository's reference rung for a 56-byte `did:key`, a 22-character request id and a
10-digit deadline. This crate's link builder is held to the same bytes, so the two encoders cannot drift.
