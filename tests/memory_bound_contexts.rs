//! A paired agent bound to several memories (`Config::bound_contexts`): reads
//! span every one of them, a write goes to the first unless it names another
//! in the bound set, and a store bound to one memory behaves as it always has.

mod common;

use std::sync::Arc;

use common::*;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use vta_agent_memory::record::{MemoryKey, MemoryRecord, MemoryType};
use vta_agent_memory::rooms::{self, Found, Sources};
use vta_agent_memory::store::Store;

/// An agent's store over `vta`, working in `alpha` and bound to `alpha` and `beta`.
fn bound(vta: &Arc<FakeMemoryKeyspace>) -> Store {
    store_on(vta, "alpha").with_bound(vec!["alpha".into(), "beta".into()])
}

fn record(name: &str) -> MemoryRecord {
    MemoryRecord::new(
        MemoryType::Project,
        name,
        format!("about {name}"),
        "body",
        vec![],
    )
}

fn key(name: &str) -> String {
    MemoryKey::new(MemoryType::Project, name)
        .unwrap()
        .to_string()
}

fn held(vta: &FakeMemoryKeyspace, context: &str, name: &str) -> bool {
    vta.entries
        .lock()
        .unwrap()
        .contains_key(&(context.to_string(), key(name)))
}

#[tokio::test]
async fn a_memory_in_the_second_bound_context_is_recalled_and_listed() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    store_on(&vta, "alpha")
        .save(&record("alpha deploys"))
        .await
        .unwrap();
    // Saved straight into `beta`, as the user's wallet or another agent could.
    store_on(&vta, "beta")
        .save(&record("beta deploys"))
        .await
        .unwrap();
    let store = bound(&vta);

    let recall = store.recall_bound("deploys", None, 10).await.unwrap();
    let mut found: Vec<(String, String)> = recall
        .hits
        .iter()
        .map(|(memory, h)| (memory.clone(), h.entry.key.to_string()))
        .collect();
    found.sort();
    assert_eq!(
        found,
        vec![
            ("alpha".to_string(), key("alpha deploys")),
            ("beta".to_string(), key("beta deploys")),
        ]
    );
    assert!(recall.unavailable.is_empty());

    // The limit applies after the merge.
    assert_eq!(
        store
            .recall_bound("deploys", None, 1)
            .await
            .unwrap()
            .hits
            .len(),
        1
    );

    let listed = store.list_bound(None).await.unwrap();
    let in_order: Vec<(String, Vec<String>)> = listed
        .found
        .iter()
        .map(|(m, l)| {
            (
                m.clone(),
                l.entries.iter().map(|e| e.key.to_string()).collect(),
            )
        })
        .collect();
    assert_eq!(
        in_order,
        vec![
            ("alpha".to_string(), vec![key("alpha deploys")]),
            ("beta".to_string(), vec![key("beta deploys")]),
        ],
        "in bound order"
    );

    // Recall across sources (the MCP tool's path) carries each hit's memory.
    let sources = Sources {
        personal: true,
        rooms: vec![],
    };
    let got = rooms::recall(
        &store,
        &sources,
        "beta",
        None,
        10,
        &TrustTaskVmResolver::did_key_only(),
    )
    .await
    .unwrap();
    assert_eq!(got.found.len(), 1);
    assert!(matches!(&got.found[0], Found::Memory(_, m) if m == "beta"));
    assert_eq!(got.found[0].summary()["source"]["contextId"], "beta");
}

#[tokio::test]
async fn a_save_naming_the_second_memory_lands_there_and_reads_back() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    let store = bound(&vta);

    let beta = store.in_memory(Some("beta")).unwrap();
    beta.save(&record("beta note")).await.unwrap();
    assert!(held(&vta, "beta", "beta note"));
    assert!(!held(&vta, "alpha", "beta note"), "not in the first memory");

    // Signed for `beta`, so it checks there, and recall finds it.
    let key = MemoryKey::new(MemoryType::Project, "beta note").unwrap();
    assert!(beta.get(&key).await.unwrap().is_some());
    assert!(
        store.get(&key).await.unwrap().is_none(),
        "the default memory is `alpha`"
    );
    let recall = store.recall_bound("beta note", None, 10).await.unwrap();
    assert_eq!(recall.hits.len(), 1);
    assert_eq!(recall.hits[0].0, "beta");
    assert!(recall.refused.is_empty(), "{:?}", recall.refused);
}

#[tokio::test]
async fn a_save_naming_no_memory_lands_in_the_first() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    let store = bound(&vta);

    let default = store.in_memory(None).unwrap();
    assert_eq!(default.context_id(), "alpha");
    default.save(&record("plain note")).await.unwrap();
    assert!(held(&vta, "alpha", "plain note"));
    assert!(!held(&vta, "beta", "plain note"));
}

#[tokio::test]
async fn a_memory_outside_the_bound_set_is_refused_and_nothing_is_sent() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    let store = bound(&vta);

    let Err(err) = store.in_memory(Some("gamma")) else {
        panic!("`gamma` is not bound");
    };
    assert!(format!("{err:#}").contains("gamma"), "{err:#}");

    // Bound to one memory, only that one may be named.
    let single = store_on(&vta, "alpha");
    assert!(single.in_memory(Some("beta")).is_err());
    assert_eq!(
        single.in_memory(Some("alpha")).unwrap().context_id(),
        "alpha"
    );

    assert!(vta.recorded().is_empty(), "refused before the VTA");
    assert_eq!(vta.len(), 0);
}

#[tokio::test]
async fn an_empty_bound_set_reads_the_one_context_as_before() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    store_on(&vta, "alpha")
        .save(&record("alpha deploys"))
        .await
        .unwrap();
    store_on(&vta, "beta")
        .save(&record("beta deploys"))
        .await
        .unwrap();
    let store = store_on(&vta, "alpha");

    assert_eq!(store.memories(), vec!["alpha"]);
    let recall = store.recall_bound("deploys", None, 10).await.unwrap();
    let keys: Vec<_> = recall
        .hits
        .iter()
        .map(|(_, h)| h.entry.key.to_string())
        .collect();
    assert_eq!(keys, vec![key("alpha deploys")]);
    let listed = store.list_bound(None).await.unwrap();
    assert_eq!(listed.found.len(), 1);
    assert_eq!(listed.found[0].1.entries.len(), 1);

    // A refused read is still the error it always was.
    *vta.bound.lock().unwrap() = Some(vec!["beta".into()]);
    let Err(err) = store.recall_bound("deploys", None, 10).await else {
        panic!("an unreadable context is an error");
    };
    assert!(format!("{err:#}").contains("permissionDenied"), "{err:#}");
}

#[tokio::test]
async fn one_unreadable_memory_does_not_sink_the_others() {
    let vta = Arc::new(FakeMemoryKeyspace::default());
    store_on(&vta, "alpha")
        .save(&record("alpha deploys"))
        .await
        .unwrap();
    // The ACL entry no longer reaches `beta`.
    *vta.bound.lock().unwrap() = Some(vec!["alpha".into()]);
    let store = bound(&vta);

    let recall = store.recall_bound("deploys", None, 10).await.unwrap();
    assert_eq!(recall.hits.len(), 1);
    assert_eq!(recall.unavailable.len(), 1);
    assert_eq!(recall.unavailable[0].0, "beta");
    assert!(recall.unavailable[0].1.contains("permissionDenied"));

    let listed = store.list_bound(None).await.unwrap();
    assert_eq!(listed.found.len(), 1);
    assert_eq!(listed.unavailable[0].0, "beta");

    // None readable: the error, as for a single memory.
    *vta.revoked.lock().unwrap() = true;
    assert!(store.list_bound(None).await.is_err());
}
