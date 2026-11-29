# DRAFT: the starter's `auth/oob` schemas for `deviceEnrol`

**A draft's, not a specification's.** Copied unchanged (byte-identical) from
[trustoverip/dtgwg-trust-tasks-tf #1386](https://github.com/trustoverip/dtgwg-trust-tasks-tf/pull/1386), an open pull
request, at commit `ceda53bca5c0ba3ca5d18c65b7e727b0a750dc49`. That is the same commit keyring-wallet's approver-side
fixtures record (`packages/core/src/modules/connected-agents/__tests__/fixtures/auth-oob-draft-1386/DRAFT_COMMIT.sha`),
which hold the approver's tasks only; these are the starter's two.

| File here | Source at that commit |
| --- | --- |
| `request-0.3.payload.schema.json` | `specs/auth/oob/request/0.3/payload.schema.json` |
| `redeem-0.3.payload.schema.json` | `specs/auth/oob/redeem/0.3/payload.schema.json` |

No VTA serves `auth/oob` `deviceEnrol` (VTI 0.79.0 to 0.87.2), so `tests/connect_oob.rs` holds this crate's starter
side to these against a fake service only. When the draft moves, re-fetch both at its new head and update this README.
