//! One `serve` holds an agent's chat: a second asks, is told who has it in plain words, and `status` says the same; a
//! lock left by a process that died is taken over.

use chrono::{TimeZone, Utc};
use vta_agent_memory::connect::holder::{Claim, claim, current, path_beside};

fn at(h: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, h, 0, 0).unwrap()
}

#[test]
fn a_second_serve_is_told_who_holds_the_chat_in_plain_words() {
    let dir = tempfile::tempdir().unwrap();
    let lock = path_beside(&dir.path().join("config.toml"));
    let first = claim(&lock, 4242, at(9)).unwrap();
    assert!(matches!(first, Claim::Held(_)));

    let Claim::Taken(Some(holder)) = claim(&lock, 5151, at(10)).unwrap() else {
        panic!("the second claim must be refused, naming the holder");
    };
    assert_eq!(holder.pid, 4242);
    assert_eq!(holder.started_at, at(9));
    let line = holder.message();
    assert!(
        line.starts_with("another serve already holds this agent's chat (started 2026-12-01 09:00:00 UTC, pid 4242)"),
        "{line}"
    );
    assert!(line.contains("this one will not run chat"), "{line}");
    assert!(
        !line.to_lowercase().contains("lock"),
        "no raw lock error: {line}"
    );
    // The holder is unchanged by the refused attempt.
    assert_eq!(current(&lock).unwrap().pid, 4242);
}

#[test]
fn status_names_the_holder_and_says_nothing_once_it_has_gone() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let lock = path_beside(&config);
    assert!(current(&lock).is_none(), "no file, no holder");
    assert!(vta_agent_memory::cli_inbox::status(&config)["chatHeldBy"].is_null());

    let held = claim(&lock, 777, at(9)).unwrap();
    let status = vta_agent_memory::cli_inbox::status(&config);
    assert_eq!(status["chatHeldBy"]["pid"], 777);
    assert!(
        status["chatHeldBy"]["summary"]
            .as_str()
            .unwrap()
            .contains("pid 777"),
        "{status}"
    );

    drop(held);
    assert!(current(&lock).is_none(), "released: the note is a dead one");
    assert!(vta_agent_memory::cli_inbox::status(&config)["chatHeldBy"].is_null());
}

#[test]
fn a_lock_left_by_a_dead_process_is_taken_over() {
    let dir = tempfile::tempdir().unwrap();
    let lock = path_beside(&dir.path().join("config.toml"));
    // What a killed `serve` leaves: the file with its note, and no live lock on it.
    std::fs::write(
        &lock,
        r#"{"pid":999999,"startedAt":"2026-11-30T08:00:00Z"}"#,
    )
    .unwrap();
    assert!(current(&lock).is_none(), "a dead holder is not reported");
    let taken = claim(&lock, 31337, at(11)).unwrap();
    assert!(matches!(taken, Claim::Held(_)), "{taken:?}");
    let now = current(&lock).unwrap();
    assert_eq!((now.pid, now.started_at), (31337, at(11)));

    // A damaged note on a free lock does not get in the way either.
    drop(taken);
    std::fs::write(&lock, "not json").unwrap();
    assert!(matches!(claim(&lock, 1, at(12)).unwrap(), Claim::Held(_)));
}

#[test]
fn a_held_lock_with_an_unreadable_note_still_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let lock = path_beside(&dir.path().join("config.toml"));
    let held = claim(&lock, 1, at(9)).unwrap();
    std::fs::write(&lock, "").unwrap();
    assert!(matches!(
        claim(&lock, 2, at(10)).unwrap(),
        Claim::Taken(None)
    ));
    drop(held);
}

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use vta_agent_memory::connect::holder::wait_for_chat;

#[tokio::test]
async fn a_standby_serve_takes_the_chat_when_the_holder_ends() {
    let dir = tempfile::tempdir().unwrap();
    let lock = path_beside(&dir.path().join("config.toml"));
    let held = claim(&lock, 100, at(9)).unwrap();
    let stop = AtomicBool::new(false);
    let waiter = tokio::spawn({
        let lock = lock.clone();
        async move { wait_for_chat(lock, 200, Duration::from_millis(20), &stop).await }
    });
    // While the holder lives, the standby keeps waiting and the holder is unchanged.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "a live holder is never displaced");
    assert_eq!(current(&lock).unwrap().pid, 100);
    drop(held);
    let taken = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("the standby retries")
        .unwrap();
    assert!(
        taken.is_some(),
        "it holds the chat once the holder has ended"
    );
    assert_eq!(current(&lock).unwrap().pid, 200);
}

#[tokio::test]
async fn a_standby_serve_that_is_stopped_stops_asking() {
    let dir = tempfile::tempdir().unwrap();
    let lock = path_beside(&dir.path().join("config.toml"));
    let _held = claim(&lock, 100, at(9)).unwrap();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let waiter = tokio::spawn({
        let (lock, stop) = (lock.clone(), stop.clone());
        async move {
            wait_for_chat(lock, 200, Duration::from_millis(20), &stop)
                .await
                .is_none()
        }
    });
    stop.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap()
    );
    assert_eq!(current(&lock).unwrap().pid, 100, "nothing was taken");
}
