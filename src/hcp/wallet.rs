//! What the agent holds under each grant: the grant, every token issued under it, and the copies of context
//! disclosed under it, each with its `useUntil`. A port of the TS client's `wallet.ts`.
//!
//! Tokens live here, in memory only, and nowhere else: nothing here is `Serialize`, the wallet's `Debug` shows no
//! token, and every view handed out ([`GrantView`]) carries a token count, never a token. Only the agent, building
//! a query, reads one ([`Wallet::token_for`], crate-private).
//!
//! A grant is not used at or after its end, [`ends_at`] (agent-connect plan D42): [`Wallet::token_for`] has no token
//! for it then, and [`Wallet::purge_expired`] forgets it. A temporary grant ends at its `expiresAt`. A grant with no
//! `expiresAt` (persistent) is used as a temporary one: the agent never asks for persistence (D42) and keeps its
//! tokens in memory only (Q12), so it ends [`PERSISTENT_GRANT_USE`] after its `issuedAt`, and the next use asks again. A token is not presented at or after its own
//! `tokenExpiresAt`, which may come before the grant's end: while the grant is live and every token under it has
//! expired, [`Wallet::token_for`] says so ([`TokenFor::Expired`]), and the host resubmits the grant request on its
//! thread for a fresh token. The grant is kept.
//!
//! **Revocation is atomic with the tokens.** A revocation notice marks its grant revoked and forgets it in one step
//! ([`Wallet::revoke`]), and a grant answer is refused or stored in one step ([`Wallet::add_token`]), both under the
//! one lock the agent holds the wallet in. So an answer racing a notice is either stored and then forgotten, or
//! refused: never stored after the notice. A tombstone is kept [`REVOKED_RETENTION`].

use std::collections::{HashMap, VecDeque};
use std::fmt;

use chrono::{DateTime, Utc};

use super::wire::{Directive, Grant, GrantType};

/// How long the agent uses a grant that has no `expiresAt` (a persistent grant), from its `issuedAt`: HCP 6.1.3's
/// temporary default. A persistent grant that does name an `expiresAt` ends at the earlier of the two.
pub const PERSISTENT_GRANT_USE: std::time::Duration = std::time::Duration::from_secs(4 * 3600);

/// How many dropped tokens [`Wallet::contains_token`] still checks for (the oldest go first).
pub const MAX_GUARDED_FORGOTTEN_TOKENS: usize = 1000;

/// How long a revoked grant's tombstone is kept. A temporary grant lasts at most 24 hours, so a grant answer
/// arriving more than a day after its revocation carries a grant that has ended anyway (and is never used).
pub const REVOKED_RETENTION: std::time::Duration = std::time::Duration::from_secs(25 * 3600);

/// At most this many revocation tombstones are kept (the oldest go first).
pub const MAX_REVOKED_TOMBSTONES: usize = 10_000;

/// What [`Wallet::token_for`] found.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum TokenFor {
    /// The newest token whose `tokenExpiresAt` has not passed.
    Token(String),
    /// The grant is live, but every token under it has expired: resubmit on `thread_id` for a fresh one.
    Expired { thread_id: String },
    /// Not held, or ended.
    None,
}

/// A grant answer refused because a revocation notice named the grant first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked;

/// A copy of one disclosed entry, as the agent keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// The provider's reference to the entry (a disclosure's `ref`, or a whole entry's `id`).
    pub reference: String,
    /// The entry's text, when its content carries a string `value`.
    pub text: Option<String>,
    pub categories: Vec<String>,
    /// The latest instant the copy may be used: the provider's `useUntil`, capped (see [`super::query`]).
    pub use_until: String,
    pub purpose: String,
    pub retrieval_id: String,
}

/// A grant as code outside the wallet may see it: no token.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantView {
    pub grant_id: String,
    pub thread_id: String,
    pub grant: Grant,
    pub token_expires_at: String,
    /// How many tokens the agent holds under the grant (never the tokens).
    pub token_count: usize,
    pub copies: Vec<Copy>,
    /// The directives the last query returned, for the host to apply in code (HCP 6.4, 10.5).
    pub directives: Vec<Directive>,
}

struct Held {
    thread_id: String,
    grant: Grant,
    token_expires_at: String,
    /// Every token issued under the grant, oldest first, with its `tokenExpiresAt`.
    tokens: Vec<(String, String)>,
    copies: Vec<Copy>,
    directives: Vec<Directive>,
}

/// The agent's grants and tokens. See the module docs.
#[derive(Default)]
pub struct Wallet {
    held: HashMap<String, Held>,
    /// Tokens of grants the agent forgot, kept only so [`Wallet::contains_token`] still recognises one.
    forgotten: VecDeque<String>,
    /// Grants a revocation notice named, with when: an answer under one is refused. Oldest first.
    revoked: VecDeque<(String, DateTime<Utc>)>,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("grants", &self.held.keys().collect::<Vec<_>>())
            .field("tokens", &"<redacted>")
            .field("revoked", &self.revoked.len())
            .finish()
    }
}

fn parse(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(t)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// When the agent stops using `grant`: a temporary grant's `expiresAt`; for a persistent grant, or one with no
/// `expiresAt`, at most [`PERSISTENT_GRANT_USE`] after its `issuedAt`. None (treated as ended) when a time it needs
/// does not parse.
pub fn ends_at(grant: &Grant) -> Option<DateTime<Utc>> {
    let capped = || {
        let held_for = chrono::Duration::from_std(PERSISTENT_GRANT_USE).ok()?;
        parse(&grant.issued_at).map(|t| t + held_for)
    };
    match grant.expires_at.as_deref() {
        Some(end) if grant.grant_type == GrantType::Temporary => parse(end),
        Some(end) => Some(parse(end)?.min(capped()?)),
        None => capped(),
    }
}

/// Whether `grant` has ended at `now` ([`ends_at`]). A grant whose end does not parse is treated as ended.
fn ended(grant: &Grant, now: DateTime<Utc>) -> bool {
    ends_at(grant).is_none_or(|e| now >= e)
}

impl Wallet {
    /// Records a token issued under `grant` (a first grant answer, or a resubmission's new token). Returns how
    /// many tokens are now held under it, or [`Revoked`] (and stores nothing) when a revocation notice named the
    /// grant first.
    pub fn add_token(
        &mut self,
        thread_id: &str,
        grant: Grant,
        token: String,
        token_expires_at: String,
    ) -> Result<usize, Revoked> {
        if self.is_revoked(&grant.grant_id) {
            return Err(Revoked);
        }
        let held = self
            .held
            .entry(grant.grant_id.clone())
            .or_insert_with(|| Held {
                thread_id: thread_id.to_string(),
                grant: grant.clone(),
                token_expires_at: token_expires_at.clone(),
                tokens: Vec::new(),
                copies: Vec::new(),
                directives: Vec::new(),
            });
        held.grant = grant;
        held.token_expires_at = token_expires_at.clone();
        if !held.tokens.iter().any(|(t, _)| *t == token) {
            held.tokens.push((token, token_expires_at));
        }
        Ok(held.tokens.len())
    }

    pub fn has(&self, grant_id: &str) -> bool {
        self.held.contains_key(grant_id)
    }

    /// Whether a revocation notice named `grant_id` (within [`REVOKED_RETENTION`]).
    pub fn is_revoked(&self, grant_id: &str) -> bool {
        self.revoked.iter().any(|(id, _)| id == grant_id)
    }

    /// A revocation notice named `grant_id`, at `now`: marks it revoked (a later answer under it is refused) and
    /// forgets it, in one step. Returns whether the grant was held.
    pub fn revoke(&mut self, grant_id: &str, now: DateTime<Utc>) -> bool {
        if !self.is_revoked(grant_id) {
            self.revoked.push_back((grant_id.to_string(), now));
        }
        self.prune_revoked(now);
        self.forget(grant_id)
    }

    fn prune_revoked(&mut self, now: DateTime<Utc>) {
        let retention =
            chrono::Duration::from_std(REVOKED_RETENTION).unwrap_or(chrono::Duration::MAX);
        self.revoked.retain(|(_, at)| now - *at < retention);
        while self.revoked.len() > MAX_REVOKED_TOMBSTONES {
            self.revoked.pop_front();
        }
    }

    /// The token to present under `grant_id` at `now`: the newest whose `tokenExpiresAt` has not passed. See
    /// [`TokenFor`]. A `tokenExpiresAt` that does not parse is treated as passed.
    pub(crate) fn token_for(&self, grant_id: &str, now: DateTime<Utc>) -> TokenFor {
        let Some(held) = self.held.get(grant_id) else {
            return TokenFor::None;
        };
        if ended(&held.grant, now) {
            return TokenFor::None;
        }
        match held
            .tokens
            .iter()
            .rev()
            .find(|(_, expires_at)| parse(expires_at).is_some_and(|e| now < e))
        {
            Some((token, _)) => TokenFor::Token(token.clone()),
            None => TokenFor::Expired {
                thread_id: held.thread_id.clone(),
            },
        }
    }

    /// Keeps `copies` disclosed under `grant_id`, and the `directives` the same answer carried. Nothing is kept
    /// for a grant no longer held.
    pub fn add_copies(&mut self, grant_id: &str, copies: Vec<Copy>, directives: Vec<Directive>) {
        if let Some(held) = self.held.get_mut(grant_id) {
            held.copies.extend(copies);
            held.directives = directives;
        }
    }

    /// Replaces a held grant's record with `grant` as the provider now reports it (hcp/grants/read-own), and its
    /// directives with `directives`. Tokens and copies are kept. Returns whether the grant was held; nothing is
    /// kept for a grant no longer held.
    pub fn refresh(&mut self, grant: Grant, directives: Vec<Directive>) -> bool {
        let Some(held) = self.held.get_mut(&grant.grant_id) else {
            return false;
        };
        held.grant = grant;
        held.directives = directives;
        true
    }

    /// Stops using a grant: drops its tokens and every copy disclosed under it (HCP 6.2.2, 7.6). Returns whether
    /// the agent held it.
    pub fn forget(&mut self, grant_id: &str) -> bool {
        let Some(held) = self.held.remove(grant_id) else {
            return false;
        };
        self.forgotten
            .extend(held.tokens.into_iter().map(|(t, _)| t));
        while self.forgotten.len() > MAX_GUARDED_FORGOTTEN_TOKENS {
            self.forgotten.pop_front();
        }
        true
    }

    /// Drops every copy whose `useUntil` has passed (HCP 7.6), forgets every grant that has ended (D42), and drops
    /// tombstones past [`REVOKED_RETENTION`]. Returns how many copies were dropped.
    pub fn purge_expired(&mut self, now: DateTime<Utc>) -> usize {
        self.prune_revoked(now);
        let ended_grants: Vec<String> = self
            .held
            .iter()
            .filter(|(_, h)| ended(&h.grant, now))
            .map(|(id, _)| id.clone())
            .collect();
        let mut dropped: usize = ended_grants
            .iter()
            .filter_map(|id| self.held.get(id))
            .map(|h| h.copies.len())
            .sum();
        for id in ended_grants {
            self.forget(&id);
        }
        for held in self.held.values_mut() {
            let before = held.copies.len();
            held.copies
                .retain(|c| parse(&c.use_until).is_some_and(|u| u > now));
            dropped += before - held.copies.len();
        }
        dropped
    }

    /// Whether `text` contains any token held, or one of the last [`MAX_GUARDED_FORGOTTEN_TOKENS`] dropped.
    pub fn contains_token(&self, text: &str) -> bool {
        self.held
            .values()
            .flat_map(|h| h.tokens.iter().map(|(t, _)| t))
            .chain(self.forgotten.iter())
            .any(|t| !t.is_empty() && text.contains(t.as_str()))
    }

    pub fn view(&self, grant_id: &str) -> Option<GrantView> {
        let h = self.held.get(grant_id)?;
        Some(GrantView {
            grant_id: grant_id.to_string(),
            thread_id: h.thread_id.clone(),
            grant: h.grant.clone(),
            token_expires_at: h.token_expires_at.clone(),
            token_count: h.tokens.len(),
            copies: h.copies.clone(),
            directives: h.directives.clone(),
        })
    }

    /// Every grant held, ordered by grant id.
    pub fn list(&self) -> Vec<GrantView> {
        let mut ids: Vec<&String> = self.held.keys().collect();
        ids.sort();
        ids.into_iter().filter_map(|id| self.view(id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const END: &str = "2026-11-30T16:00:00Z";

    fn at(t: &str) -> DateTime<Utc> {
        parse(t).unwrap()
    }

    fn grant(id: &str, expires_at: &str) -> Grant {
        serde_json::from_value(json!({
            "grantId": id, "subject": { "id": "s" }, "authorizingPrincipal": { "id": "s" },
            "client": { "id": "did:key:z6MkAgent" }, "access": [], "grantType": "temporary",
            "issuedAt": "2026-11-30T12:00:00Z", "expiresAt": expires_at, "status": "active"
        }))
        .unwrap()
    }

    fn grant_of(grant_type: &str, expires_at: Value) -> Grant {
        let mut g = json!({
            "grantId": "g1", "subject": { "id": "s" }, "authorizingPrincipal": { "id": "s" },
            "client": { "id": "did:key:z6MkAgent" }, "access": [], "grantType": grant_type,
            "issuedAt": "2026-11-30T12:00:00Z", "status": "active"
        });
        if !expires_at.is_null() || grant_type == "temporary" {
            g["expiresAt"] = expires_at;
        }
        serde_json::from_value(g).unwrap()
    }

    #[test]
    fn a_grant_with_no_expires_at_is_used_for_at_most_four_hours_from_its_issue() {
        let cap = at("2026-11-30T16:00:00Z");
        // Persistent, `expiresAt` null (HCP 6.1.4) or absent: four hours from `issuedAt`.
        let null: Grant = serde_json::from_value(json!({
            "grantId": "g1", "subject": { "id": "s" }, "authorizingPrincipal": { "id": "s" },
            "client": { "id": "c" }, "access": [], "grantType": "persistent",
            "issuedAt": "2026-11-30T12:00:00Z", "expiresAt": null, "status": "active"
        }))
        .unwrap();
        assert_eq!(null.expires_at, None);
        assert_eq!(ends_at(&null), Some(cap));
        assert_eq!(ends_at(&grant_of("persistent", Value::Null)), Some(cap));
        // A persistent grant that names an end: the earlier of the two.
        assert_eq!(
            ends_at(&grant_of("persistent", json!("2026-12-30T12:00:00Z"))),
            Some(cap)
        );
        assert_eq!(
            ends_at(&grant_of("persistent", json!("2026-11-30T13:00:00Z"))),
            Some(at("2026-11-30T13:00:00Z"))
        );
        // A temporary grant with no end (the schema forbids it): four hours too, never unbounded.
        assert_eq!(ends_at(&grant_of("temporary", Value::Null)), Some(cap));
        // A temporary grant: its own `expiresAt`, whatever its length.
        assert_eq!(
            ends_at(&grant_of("temporary", json!("2026-11-30T20:00:00Z"))),
            Some(at("2026-11-30T20:00:00Z"))
        );
        // An end that does not parse: ended.
        assert_eq!(ends_at(&grant_of("persistent", json!("soon"))), None);

        let mut w = Wallet::default();
        w.add_token("th", null, "hcp_at_one".into(), END.into())
            .unwrap();
        assert!(
            w.token_for("g1", at("2026-11-30T15:59:59Z")) == TokenFor::Token("hcp_at_one".into())
        );
        assert!(w.token_for("g1", cap) == TokenFor::None);
        w.purge_expired(cap);
        assert!(!w.has("g1"));
    }

    fn copy(use_until: &str) -> Copy {
        Copy {
            reference: "r".into(),
            text: Some("t".into()),
            categories: vec!["preferences".into()],
            use_until: use_until.into(),
            purpose: "p".into(),
            retrieval_id: "x".into(),
        }
    }

    #[test]
    fn tokens_are_kept_newest_last_and_never_shown() {
        let mut w = Wallet::default();
        let g = grant("g1", "2026-11-30T16:00:00Z");
        assert_eq!(
            w.add_token("th", g.clone(), "hcp_at_one".into(), END.into()),
            Ok(1)
        );
        assert_eq!(
            w.add_token("th", g.clone(), "hcp_at_two".into(), END.into()),
            Ok(2)
        );
        assert_eq!(w.add_token("th", g, "hcp_at_two".into(), END.into()), Ok(2));
        let now = at("2026-11-30T12:00:00Z");
        assert!(w.token_for("g1", now) == TokenFor::Token("hcp_at_two".into()));
        let shown = format!("{w:?} {:?} {:?}", w.view("g1"), w.list());
        assert!(!shown.contains("hcp_at_"), "{shown}");
        assert_eq!(w.view("g1").unwrap().token_count, 2);
    }

    #[test]
    fn a_grant_is_not_used_at_its_expires_at() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            END.into(),
        )
        .unwrap();
        assert!(matches!(
            w.token_for("g1", at("2026-11-30T15:59:59Z")),
            TokenFor::Token(_)
        ));
        assert!(w.token_for("g1", at("2026-11-30T16:00:00Z")) == TokenFor::None);
        assert!(w.has("g1"), "still held until purged");
        w.purge_expired(at("2026-11-30T16:00:00Z"));
        assert!(!w.has("g1"));
        assert!(w.contains_token("…hcp_at_one…"), "still guarded");
    }

    #[test]
    fn forgetting_drops_tokens_and_copies_but_the_guard_still_knows_the_tokens() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            END.into(),
        )
        .unwrap();
        w.add_copies("g1", vec![copy("2026-11-30T13:00:00Z")], Vec::new());
        assert!(w.forget("g1"));
        assert!(!w.forget("g1"));
        assert!(w.view("g1").is_none());
        assert!(w.contains_token("x hcp_at_one y"));
        assert!(!w.contains_token("hcp_at_on"));
        w.add_copies("g1", vec![copy("2026-11-30T13:00:00Z")], Vec::new());
        assert!(w.list().is_empty(), "no copies kept for a grant not held");
    }

    #[test]
    fn the_guard_remembers_only_the_last_dropped_tokens() {
        let mut w = Wallet::default();
        for i in 0..=MAX_GUARDED_FORGOTTEN_TOKENS {
            let id = format!("g{i}");
            w.add_token(
                "th",
                grant(&id, "2026-11-30T16:00:00Z"),
                format!("hcp_at_[{i}]"),
                END.into(),
            )
            .unwrap();
            w.forget(&id);
        }
        assert!(!w.contains_token("hcp_at_[0]"));
        assert!(w.contains_token("hcp_at_[1]"));
        assert!(w.contains_token(&format!("hcp_at_[{MAX_GUARDED_FORGOTTEN_TOKENS}]")));
    }

    #[test]
    fn expired_copies_are_purged() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            END.into(),
        )
        .unwrap();
        w.add_copies(
            "g1",
            vec![copy("2026-11-30T13:00:00Z"), copy("2026-11-30T14:00:00Z")],
            Vec::new(),
        );
        assert_eq!(w.purge_expired(at("2026-11-30T13:00:00Z")), 1);
        assert_eq!(w.view("g1").unwrap().copies.len(), 1);
    }

    #[test]
    fn a_token_is_not_presented_past_its_token_expires_at_while_the_grant_is_kept() {
        let mut w = Wallet::default();
        let g = grant("g1", END);
        w.add_token(
            "th",
            g.clone(),
            "hcp_at_one".into(),
            "2026-11-30T12:10:00Z".into(),
        )
        .unwrap();
        let t = |w: &Wallet, when: &str| w.token_for("g1", at(when));
        assert!(t(&w, "2026-11-30T12:09:59Z") == TokenFor::Token("hcp_at_one".into()));
        assert!(
            t(&w, "2026-11-30T12:10:00Z")
                == TokenFor::Expired {
                    thread_id: "th".into()
                }
        );
        w.purge_expired(at("2026-11-30T12:10:00Z"));
        assert!(w.has("g1"), "the grant is live: kept for a resubmission");
        // A resubmission's fresh token is presented; an older live one is not preferred over it.
        w.add_token(
            "th",
            g.clone(),
            "hcp_at_two".into(),
            "2026-11-30T12:20:00Z".into(),
        )
        .unwrap();
        assert!(t(&w, "2026-11-30T12:15:00Z") == TokenFor::Token("hcp_at_two".into()));
        // A token expiry that does not parse is treated as passed.
        w.add_token("th", g, "hcp_at_three".into(), "soon".into())
            .unwrap();
        assert!(t(&w, "2026-11-30T12:15:00Z") == TokenFor::Token("hcp_at_two".into()));
        // At the grant's end there is nothing to resubmit for.
        assert!(t(&w, END) == TokenFor::None);
    }

    #[test]
    fn a_revoked_grant_is_forgotten_and_an_answer_under_it_refused_until_the_tombstone_is_pruned() {
        let mut w = Wallet::default();
        let now = at("2026-11-30T12:00:00Z");
        w.add_token("th", grant("g1", END), "hcp_at_one".into(), END.into())
            .unwrap();
        assert!(w.revoke("g1", now));
        assert!(!w.has("g1") && w.is_revoked("g1"));
        assert!(w.contains_token("hcp_at_one"), "still guarded");
        assert_eq!(
            w.add_token("th", grant("g1", END), "hcp_at_two".into(), END.into()),
            Err(Revoked)
        );
        assert!(!w.has("g1"));
        assert!(
            !w.contains_token("hcp_at_two"),
            "the refused token was never stored"
        );
        // A notice for a grant never held still leaves a tombstone.
        assert!(!w.revoke("g2", now));
        assert!(w.is_revoked("g2"));
        let later = now + chrono::Duration::from_std(REVOKED_RETENTION).unwrap();
        w.purge_expired(later);
        assert!(!w.is_revoked("g1") && !w.is_revoked("g2"));
    }

    #[test]
    fn revocation_tombstones_are_capped_oldest_first() {
        let mut w = Wallet::default();
        let now = at("2026-11-30T12:00:00Z");
        for i in 0..=MAX_REVOKED_TOMBSTONES {
            w.revoke(&format!("g{i}"), now);
        }
        assert!(!w.is_revoked("g0"));
        assert!(w.is_revoked("g1"));
        assert!(w.is_revoked(&format!("g{MAX_REVOKED_TOMBSTONES}")));
    }

    /// The notice and the answer race on two threads, many times over. Whatever the order, a grant a notice named
    /// is never held afterwards: the answer is either refused, or stored and then forgotten by the notice.
    #[test]
    fn a_grant_answer_racing_its_revocation_notice_is_never_held_after_both() {
        use std::sync::{Arc, Barrier, Mutex};
        let now = at("2026-11-30T12:00:00Z");
        let (mut refused, mut forgotten) = (0, 0);
        for i in 0..300 {
            let wallet = Arc::new(Mutex::new(Wallet::default()));
            let id = format!("g{i}");
            let barrier = Arc::new(Barrier::new(2));
            let answer = {
                let (wallet, barrier, id) = (wallet.clone(), barrier.clone(), id.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    wallet.lock().unwrap().add_token(
                        "th",
                        grant(&id, END),
                        format!("hcp_at_{id}"),
                        END.into(),
                    )
                })
            };
            let notice = {
                let (wallet, barrier, id) = (wallet.clone(), barrier.clone(), id.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    wallet.lock().unwrap().revoke(&id, now)
                })
            };
            let stored = answer.join().unwrap();
            let was_held = notice.join().unwrap();
            let w = wallet.lock().unwrap();
            assert!(!w.has(&id), "iteration {i}: a revoked grant is held");
            match stored {
                Err(Revoked) => refused += 1,
                Ok(_) => {
                    assert!(
                        was_held,
                        "iteration {i}: stored but the notice did not forget it"
                    );
                    forgotten += 1;
                }
            }
        }
        assert_eq!(refused + forgotten, 300);
    }
}
