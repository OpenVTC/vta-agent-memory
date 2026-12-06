# Release checklist

What has to be true before the plugin is released. The plugin reaches people who have it when the `version` in
`.claude-plugin/plugin.json` changes on `main` (`claude plugin update` compares it); the prebuilt binaries come from a
tag `v*`, which `.github/workflows/release.yml` builds and publishes. The `release gate` job in
`.github/workflows/ci.yml` runs on a pull request that changes that version and on a tag, and `release.yml` runs it
again before it builds or publishes anything. It fails while anything below that it checks is missing.

## Native readers of the fixed reply

The fixed reply is the one thing the plugin says, in its owner's name, to people who are not its owner: with
"Answers other people" off, a mention by anyone else gets it (agent-connect plan §3.13, D16, step 10b / 7.15). The
English is the source. The French and Brazilian Portuguese are first drafts until a native reader of each has read and
approved them; it is row 162 (`OthersReply`) of the translations brief in keyring-wallet,
`docs/briefs/2026-12-01-agent-connect-translations.md`.

Fill in a row once its reader has approved the wording:

- **Reader**: the native reader's name.
- **Approved**: the date they approved it, as `YYYY-MM-DD`.
- **Wording**: the exact text they approved. It must equal that locale's text in `src/connect/others/messages.json`;
  if the wording changes after the read, it needs a new read, and the row is emptied again.

`scripts/release-gate.py` checks this table: on every pull request that it is well formed and its wording matches
`messages.json` (`--structure-only`), and on a release that each row also has a reader and a date.

<!-- release-gate:readers:begin -->
| Locale | Reader | Approved | Wording |
| ------ | ------ | -------- | ------- |
| fr     | Glenn Gore | 2026-12-06 | Je suis un agent IA et je ne peux répondre qu'à la personne pour qui je travaille. |
| pt-br  | Glenn Gore | 2026-12-06 | Sou um agente de IA e só posso responder à pessoa para quem trabalho. |
<!-- release-gate:readers:end -->
