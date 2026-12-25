//! Joining, leaving locally and separating groups (sections 5.8, 6.4, 9).
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use rusqlite::Connection;
use splitp2p_core::crypto::Currency;
use splitp2p_core::store::{MergeOutcome as M, NewRecord, Store, StoreError};
use splitp2p_core::validate::ValidationError;
use tempfile::TempDir;

#[test]
fn joining_creates_group_and_member() {
    let mut dev = Device::new(alice(), "Alice");
    let joined = dev.store.join(&dev.key, &invite(), CREATED).unwrap();
    assert!(joined.created);
    assert_eq!(joined.id, scope().id);
    assert_eq!(dev.name_of(joined.id, dev.me()).as_deref(), Some("Alice"));
    let before = dev.digest(joined.id);
    // The same invitation opens the group instead of adding it twice.
    let again = dev
        .store
        .join(&dev.key, &invite_named(0x11, "Other name"), 5)
        .unwrap();
    assert!(!again.created);
    assert_eq!(again.id, joined.id);
    assert_eq!(dev.digest(joined.id), before);
    assert_eq!(dev.store.info(joined.id).unwrap().name(), "Kreta");
}

#[test]
fn own_group_can_be_shared() {
    let mut dev = Device::new(alice(), "Alice");
    let eur = Currency::parse("EUR").unwrap();
    let servers = vec![
        "/dns/a.example/p2p/X".to_owned(),
        "/ip4/1.2.3.4/p2p/Y".to_owned(),
    ];
    let id = dev
        .store
        .create_group(&dev.key, " Kreta ", eur, servers.clone(), 0)
        .unwrap();
    let uri = dev.store.info(id).unwrap().invite().unwrap().to_uri();
    let invite = splitp2p_core::invite::Invite::parse(&uri).unwrap();
    assert_eq!((invite.name(), invite.servers()), ("Kreta", &servers[..]));
    let mut bob = Device::new(bob(), "Bob");
    assert_eq!(bob.join(&invite), id);
    sync(&mut dev, &mut bob, id);
    assert_eq!(dev.name_of(id, bob.me()).as_deref(), Some("Bob"));
}

/// Section 3: groups with the same name are different groups.
#[test]
fn same_name_does_not_mix_groups() {
    let mut dev = Device::new(alice(), "Alice");
    let (x, y) = (
        dev.join(&invite_named(1, "Urlaub")),
        dev.join(&invite_named(2, "Urlaub")),
    );
    assert_ne!(x, y);
    dev.create(x, NewRecord::Expense(expense()));
    assert_eq!(dev.store.state(x).unwrap().timeline().len(), 1);
    assert_eq!(dev.store.state(y).unwrap().timeline().len(), 0);
    // A record of X is not accepted into Y.
    for envelope in dev.envelopes(x) {
        let outcome = dev.receive_one(y, envelope);
        assert_eq!(outcome, M::Rejected(ValidationError::WrongGroup));
    }
    dev.store.set_group_name(x, "Kreta").unwrap();
    let mut names: Vec<_> = dev.store.groups().map(|g| g.name().to_owned()).collect();
    names.sort();
    assert_eq!(names, ["Kreta", "Urlaub"]);
}

/// Acceptance: a new name in one group leaves the other group alone.
#[test]
fn names_are_separate_per_group() {
    let mut dev = Device::new(alice(), "Alice");
    let (x, y) = (
        dev.join(&invite_named(1, "X")),
        dev.join(&invite_named(2, "Y")),
    );
    dev.rename(x, "Ali");
    let y_digest = dev.digest(y);
    dev.rename(x, "Alicia");
    assert_eq!(dev.name_of(x, dev.me()).as_deref(), Some("Alicia"));
    assert_eq!(dev.name_of(y, dev.me()).as_deref(), Some("Alice"));
    assert_eq!(dev.digest(y), y_digest);
    dev.store.set_profile_name("Neu").unwrap();
    assert_eq!(dev.name_of(y, dev.me()).as_deref(), Some("Alice"));
}

/// Acceptance: delete the group locally, join again and sync.
#[test]
fn rejoining_restores_everything() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let mut bob = Device::joined(bob(), "Bob");
    for name in ["A2", "A3", "A4", "A5"] {
        alice.rename(group, name);
    }
    alice.create(group, NewRecord::Expense(expense()));
    sync(&mut alice, &mut bob, group);
    let digest = alice.digest(group);
    let balances = alice.store.state(group).unwrap().balances();

    alice.store.delete_group(group).unwrap();
    assert!(matches!(
        alice.store.state(group),
        Err(StoreError::UnknownGroup)
    ));
    alice.join(&invite());
    assert_eq!(alice.store.state(group).unwrap().records().count(), 1);
    let incoming = bob.envelopes(group);
    let outcomes = alice.receive(group, &incoming);
    assert!(outcomes.contains(&M::Replaced {
        displaced_own: true
    }));
    sync(&mut alice, &mut bob, group);
    assert_eq!(alice.digest(group), digest);
    assert_eq!(alice.store.state(group).unwrap().balances(), balances);
    assert_eq!(alice.name_of(group, alice.me()).as_deref(), Some("A5"));

    let renamed = alice.rename(group, "Alice");
    assert_eq!(renamed.rev(), 6);
    sync(&mut alice, &mut bob, group);
    assert_eq!(bob.name_of(group, alice.me()).as_deref(), Some("Alice"));
}

/// Section 5.8: with revision 1 on both sides the hash decides, but all
/// devices agree.
#[test]
fn rejoining_after_a_single_revision_converges() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let mut bob = Device::joined(bob(), "Bob");
    sync(&mut alice, &mut bob, group);
    alice.store.delete_group(group).unwrap();
    alice.store.set_profile_name("Neu").unwrap();
    alice.join(&invite());
    sync(&mut alice, &mut bob, group);
    let name = alice.name_of(group, alice.me());
    assert_eq!(name, bob.name_of(group, alice.me()));
    assert_eq!(alice.rename(group, "Klar").rev(), 2);
}

/// Acceptance: after deleting a group nothing of it is left in any table,
/// nor in the files, and other groups are unchanged.
#[test]
fn deleting_a_group_leaves_no_trace() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("data.db");
    let mut dev = Device::with_store(alice(), "Alice", Store::open(&path).unwrap());
    let secret = [0xc7; 32];
    let gone = dev.join(&invite_named(0xc7, "Geheimtreffen"));
    let kept = dev.join(&invite_named(2, "Bleibt"));
    let mut body = expense();
    body.title = "Unverwechselbar".into();
    dev.create(gone, NewRecord::Expense(body));
    dev.create(kept, NewRecord::Expense(expense()));

    let db = Connection::open(&path).unwrap();
    for id in [gone, kept] {
        let insert = "INSERT INTO blobs (group_id, hash, state) VALUES (?1, x'01', 0)";
        db.execute(insert, [&id.0[..]]).unwrap();
    }
    let query = "SELECT m.name FROM sqlite_schema m WHERE m.type = 'table' AND EXISTS
                 (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'group_id')";
    let tables: Vec<String> = {
        let mut statement = db.prepare(query).unwrap();
        statement
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(tables.len(), 4, "{tables:?}");
    let dump = |id: splitp2p_core::ids::GroupId| {
        let count = |t: &String| -> i64 {
            let sql = format!("SELECT count(*) FROM {t} WHERE group_id = ?1");
            db.query_row(&sql, [&id.0[..]], |r| r.get(0)).unwrap()
        };
        tables.iter().map(count).collect::<Vec<_>>()
    };
    let kept_rows = dump(kept);
    assert!(kept_rows.iter().chain(&dump(gone)).all(|n| *n > 0));
    let digest = dev.digest(kept);

    dev.store.delete_group(gone).unwrap();
    assert_eq!(dump(gone), [0; 4]);
    assert_eq!(dump(kept), kept_rows);
    assert_eq!(dev.digest(kept), digest);
    assert_eq!(
        dev.store.groups().map(|g| g.id()).collect::<Vec<_>>(),
        [kept]
    );
    assert!(matches!(
        dev.store.delete_group(gone),
        Err(StoreError::UnknownGroup)
    ));

    for suffix in ["", "-wal"] {
        let bytes = std::fs::read(format!("{}{suffix}", path.display())).unwrap();
        let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert!(!contains(&secret), "{suffix}");
        assert!(!contains(b"Geheimtreffen"), "{suffix}");
        assert!(!contains(b"Unverwechselbar"), "{suffix}");
    }
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.state(kept).unwrap().digest(), digest);
}

/// Section 11.2: observers have neither profile nor member record, and a
/// database belongs either to a member or to an observer.
#[test]
fn observers() {
    let mut member = Device::joined(alice(), "Alice");
    member.create(scope().id, NewRecord::Expense(expense()));
    let refused = member.store.join_as_observer(&invite_named(5, "x"), 0);
    assert!(matches!(refused, Err(StoreError::ProfileExists)));

    let mut store = Store::open_in_memory().unwrap();
    assert!(!store.is_observer());
    let joined = store.join_as_observer(&invite(), 0).unwrap();
    assert!(joined.created && store.is_observer());
    assert!(!store.join_as_observer(&invite(), 0).unwrap().created);
    assert_eq!(store.state(joined.id).unwrap().records().count(), 0);
    let refused = store.create_profile(&bob(), "Bob");
    assert!(matches!(refused, Err(StoreError::ObserverDatabase)));

    let list = member.envelopes(joined.id);
    store.receive(joined.id, &list, 0).unwrap();
    assert_eq!(
        store.state(joined.id).unwrap().digest(),
        member.digest(joined.id)
    );
    let refused = store.create(joined.id, &bob(), NewRecord::Expense(expense()), 0);
    assert!(matches!(refused, Err(StoreError::NoProfile)));
    store.delete_group(joined.id).unwrap();
    store.create_profile(&bob(), "Bob").unwrap();
}

/// What to request from another device (sections 5.6 and 6.3).
#[test]
fn wanted_versions() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let record = signed_member(&bob(), 2, "Bob");
    let key = (record.author(), record.id());
    let hash = record.payload_hash().short();
    let wants = |dev: &Device, rev, hash| dev.store.wants(group, key, rev, hash).unwrap();
    assert!(wants(&dev, 1, hash));
    dev.receive_one(group, record.to_envelope());
    let (mut less, mut more) = (hash, hash);
    less.0[7] = less.0[7].wrapping_sub(1);
    more.0[0] = more.0[0].saturating_add(1);
    assert!(!wants(&dev, 2, hash));
    assert!(!wants(&dev, 1, more));
    assert!(wants(&dev, 2, more) || more == hash);
    assert!(wants(&dev, 3, less));
}
