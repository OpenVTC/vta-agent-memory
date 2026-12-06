# Agent connect fixtures

`links-scopes.json` is copied unchanged from the Keyring wallet repository
(`berkmancenter/keyring-wallet`, `tsp-reference/ref-25-agent-pairing/fixtures/links-scopes.json`,
at commit `aaf1a5063`, wallet pull request #1067): the fallback pairing link's byte length for each scope an agent
can ask for, measured by that repository's reference rung for a 56-byte `did:key`, a 22-character request id and a
10-digit deadline. This crate's link builder is held to the same bytes, so the two encoders cannot drift.

`control-messages.json` is copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/control-messages.json`, as merged into `feat/agent-connect` by
wallet pull request #1233 at `05b2173cb`, which adds `keyring/agent/room-offer/1.1`'s optional `roomName` and its
rule; blob `14d6937d4afb53b8ab821dd887b141e7fc5cf09a`, so `git hash-object` against it is the whole check). It is generated there by
`scripts/agent-connect/control_message_vectors.py`, independent of both sides. `tests/connect_vectors_verify_upstream.rs`
runs this crate's own Trust Task proof verifier (`vta-sdk`'s) over it: the second party to the proof construction.

`introduction.json` is copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/introduction.json`, wallet pull request #1142,
merged into `feat/agent-connect` as `43e7f34ad`; this copy is the file as of `904cb520d` on that branch, #1148's
squash, which corrected the order's wording: blob `11f67d3a1455752406932255922e2406568cbb11`, so `git hash-object` against it is
the whole check). It is generated there by `scripts/agent-connect/control_message_vectors.py --introduction`:
Keyring's introduction to a paired agent, signed by the agent's ACL entry's granter (plan §11 Q7, option 3).
`tests/connect_introduction.rs` holds this crate's check to every case.

`vdc.json` is copied unchanged from the same repository (`packages/core/src/modules/connected-agents/vectors/vdc.json`,
wallet pull request #1148, squashed into `feat/agent-connect` as `904cb520d`; blob `c1c36e1ef0a8b5541350ee875f2a000261e2e625`,
so `git hash-object` against it is the whole check), generated there by
`scripts/agent-connect/control_message_vectors.py --vdc`: the owner's VDC grant to a paired agent, its digest, the
agent's acceptance, and what a receiver refuses. `tests/connect_vdc.rs` holds this crate's grant check and acceptance
to it.

`handle.json` is copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/handle.json`, as of `567afec1d` on `feat/agent-connect`; blob
`9e493cfeb123dbf5e10818a9e9dca2473effbf78`, so `git hash-object` against it is the whole check): the agent handle
derivation of plan §3.6, generated there by an implementation independent of either side. The plugin matches the handle
Keyring sends it and never derives its own; `tests/connect_mentions.rs` derives each case here only to check that the
vector is the rule the plan states, and matches each handle it gives.

`mention-report.json` is copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/mention-report.json`, as of `05b2173cb` on
`feat/agent-connect`, wallet pull request #1233's squash; blob `482598d5b9f6c11895f8a973bc06821098187054`, so
`git hash-object` against it is the whole check): the agent's report to its owner of a mention by someone else,
`keyring/agent/mention-report/1.0`, with the cases Keyring's parser reads. `tests/connect_mention_report.rs` holds this
crate's builder and check to every case.

`src/connect/others/messages.json` (not under `tests/`, since the plugin sends it) is Keyring's
`packages/core/src/modules/connected-agents/vectors/others-reply.json` copied unchanged, as of `05b2173cb` on
`feat/agent-connect` (wallet pull request #1233's squash, which corrects the path its description gives for this
copy; blob `0a7ad087b36720f293a9f18f67eacec48fe7f9c8`), with one change since: its `source` marks the fr and pt-br
wordings reviewed on 2026-12-06, as recorded in `RELEASE-CHECKLIST.md`, and Keyring's copy takes the same change. Its
`source` says which wordings are reviewed; `tests/connect_others.rs` holds that only a reviewed one is sent.

`profile-record.json` is **produced here**, not copied: the agent's `memberProfile` record as this plugin writes it
(RM6; plan step 7.15, §3.16), built from `vdc.json`'s grant and acceptance (its `source` names that file's blob).
`listed.body` is the record where the room's profile lists `delegation`, and `notListed.body` the plain name record
where it does not. `tests/connect_profile.rs` holds the plugin's builder to it byte for byte. Keyring's
`delegationRecord.ts` (`verifyDelegationRecord`) is its reader; the rolling plugin pin carries the file to Keyring.

`pairing.json`, `fingerprint.json` and `mediators.json` are copied unchanged from the same repository
(`packages/core/src/modules/connected-agents/vectors/`, as of `43b8acaa3` on `feat/agent-connect`, wallet pull request
#1603), generated there by `scripts/agent-connect/pairing_vectors.py`. SHA-256 of each copy:

- `pairing.json`: `a49ab2ee2afe14e3360d9b498796efc6cf8bdb206be7d3e487a9b910968b533b`
- `fingerprint.json`: `cd3e1aa84ffe82d6b2524a54cb44d89092965c9c5a0881cde56354e194aae4d8`
- `mediators.json`: `ad234ab4c9d3eb6e25a56efdf52a82db87f52af092b4d88e84e2bca3638cc7a7`

`pairing.json` holds the three pairing messages (`pair-claim`, `pair-number`, `pair-verdict` at 1.0), signed with test keys
only, the agent's verdicts for a typed number, and the entry rule for it; `src/connect/pair_protocol/vectors.rs` holds
the agent's half to every case. `fingerprint.json` is held by a test in `src/connect/pair_protocol/names.rs` and
`mediators.json` (the `_m` registry and its link cases) by tests in `src/connect/pair_protocol/registry.rs`. An earlier
copy of `mediators.json` (the registry alone, without the link cases) is replaced by this one.

`settings-memories.json` is written in this repository (it is not copied from Keyring): the `memories` and
`defaultMemory` members of the `settings` payload, each as present, absent, blank, not a string, not bound, and beside an
unknown key, with what the plugin keeps and the slot a save goes to. Keyring copies it unchanged into its own vectors
and checks its sender against it. `tests/connect_settings_vector.rs` drives this crate's settings parser and slot
resolution from it.
