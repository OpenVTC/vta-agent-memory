//! The rooms' poll schedule, run on a fake clock, and the host-document cache.

use std::time::{Duration, Instant};

use vta_agent_memory::connect::room_poll::Schedule;
use vta_agent_memory::connect::room_read::{LIVE_POLL_INTERVAL, LIVE_WINDOW, POLL_INTERVAL};
use vta_agent_memory::connect::room_write::{DocCache, HOST_DOCUMENT_TTL};

const S: fn(u64) -> Duration = Duration::from_secs;

#[test]
fn the_constants_are_30_seconds_idle_5_live_for_a_few_minutes() {
    assert_eq!(POLL_INTERVAL, S(30));
    assert_eq!(LIVE_POLL_INTERVAL, S(5));
    assert!(LIVE_WINDOW >= S(60));
}

#[test]
fn an_idle_schedule_polls_every_30_seconds() {
    let t0 = Instant::now();
    let mut s = Schedule::standard(POLL_INTERVAL, t0);
    assert!(s.poll_due(t0), "the first poll is at once");
    s.polled(t0, false);
    assert!(!s.poll_due(t0 + S(29)));
    assert!(s.poll_due(t0 + S(30)));
    assert!(!s.is_live(t0 + S(30)));
}

#[test]
fn a_mention_makes_the_poll_5_seconds_until_the_window_lapses_with_nothing_new() {
    let t0 = Instant::now();
    let mut s = Schedule::standard(POLL_INTERVAL, t0);
    s.polled(t0, true);
    assert!(s.is_live(t0));
    assert!(!s.poll_due(t0 + S(4)));
    assert!(s.poll_due(t0 + S(5)));
    // Quiet passes keep the 5 s rhythm while the window lasts...
    let mut now = t0 + S(5);
    while now < t0 + LIVE_WINDOW - S(5) {
        s.polled(now, false);
        assert!(s.poll_due(now + S(5)), "{:?}", now - t0);
        assert!(!s.poll_due(now + S(4)));
        now += S(5);
    }
    // ...and the pass that ends after the window goes back to 30 s.
    let late = t0 + LIVE_WINDOW + S(1);
    s.polled(late, false);
    assert!(!s.is_live(late));
    assert!(!s.poll_due(late + S(29)));
    assert!(s.poll_due(late + S(30)));
}

#[test]
fn another_mention_inside_the_window_starts_it_again() {
    let t0 = Instant::now();
    let mut s = Schedule::standard(POLL_INTERVAL, t0);
    s.polled(t0, true);
    let t1 = t0 + LIVE_WINDOW - S(2);
    s.polled(t1, true);
    let t2 = t1 + LIVE_WINDOW - S(2);
    assert!(s.is_live(t2), "the window moved with the second mention");
}

#[test]
fn a_reply_written_between_passes_pulls_the_next_poll_in() {
    let t0 = Instant::now();
    let mut s = Schedule::standard(POLL_INTERVAL, t0);
    s.polled(t0, false);
    // 10 s on, a reply is written: the next poll is 5 s after it, not 20 s.
    s.replied(t0 + S(10));
    assert!(!s.poll_due(t0 + S(14)));
    assert!(s.poll_due(t0 + S(15)));
    // A reply just before a poll that is already due soon does not push it back.
    let mut s = Schedule::standard(POLL_INTERVAL, t0);
    s.polled(t0, false);
    s.replied(t0 + S(28));
    assert!(s.poll_due(t0 + S(30)));
}

#[test]
fn a_short_idle_interval_is_never_exceeded_by_the_live_one() {
    let t0 = Instant::now();
    let mut s = Schedule::standard(Duration::from_millis(10), t0);
    s.polled(t0, true);
    assert!(s.poll_due(t0 + Duration::from_millis(10)));
}

#[test]
fn a_host_document_is_kept_until_its_ttl_and_dropped_on_clear() {
    let cache = DocCache::default();
    let t0 = Instant::now();
    let doc = serde_json::json!({ "id": "did:key:z6MkHost" });
    assert_eq!(cache.get("did:key:z6MkHost", t0, HOST_DOCUMENT_TTL), None);
    cache.put("did:key:z6MkHost", t0, doc.clone());
    assert_eq!(
        cache.get("did:key:z6MkHost", t0 + S(1), HOST_DOCUMENT_TTL),
        Some(doc.clone())
    );
    assert_eq!(cache.get("did:key:z6MkOther", t0, HOST_DOCUMENT_TTL), None);
    assert_eq!(
        cache.get(
            "did:key:z6MkHost",
            t0 + HOST_DOCUMENT_TTL,
            HOST_DOCUMENT_TTL
        ),
        None,
        "expired"
    );
    // A failed request drops what was kept.
    cache.clear();
    assert_eq!(cache.get("did:key:z6MkHost", t0, HOST_DOCUMENT_TTL), None);
}
