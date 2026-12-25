//! Storage (section 9): own changes, reopening, damage and failures.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

use common::*;
use rusqlite::Connection;
use splitp2p_core::ids::RecordId;
use splitp2p_core::record::{Content, DraftContent};
use splitp2p_core::store::{Change, MergeOutcome as M, NewRecord, Store, StoreError};
use tempfile::TempDir;

fn on_disk(dir: &TempDir) -> (Device, std::path::PathBuf) {
    let path = dir.path().join("data.db");
    let mut dev = Device::with_store(alice(), "Alice", Store::open(&path).unwrap());
    dev.join(&invite());
    (dev, path)
}
fn sql(path: &Path, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

// --- Own changes ---

#[test]
fn own_records_are_created_changed_and_deleted() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let first = dev.create(group, NewRecord::Expense(expense()));
    assert_eq!((first.rev(), first.author()), (1, dev.me()));
    let key = (first.author(), first.id());
    let mut body = expense();
    body.title = "Neu".into();
    let change = Change::Expense(body.clone());
    let second = dev
        .store
        .change(group, &dev.key, key, change, CREATED + 5)
        .unwrap();
    assert_eq!(second.rev(), 2);
    assert_eq!(
        (second.created_at(), second.updated_at()),
        (CREATED, CREATED + 5)
    );
    assert_eq!(second.content(), &Content::Expense(body));

    // The kind never changes locally.
    let wrong = dev
        .store
        .change(group, &dev.key, key, Change::Settlement(settlement()), 0);
    assert!(matches!(wrong, Err(StoreError::WrongKind)));

    let third = dev.store.delete(group, &dev.key, key, CREATED).unwrap();
    assert_eq!(
        (third.rev(), third.is_deleted(), third.kind()),
        (3, true, first.kind())
    );
    let state = dev.store.state(group).unwrap();
    assert_eq!(state.get(key), Some(&third));
    assert!(state.balances().is_empty());

    // Deleted records stay deleted locally ...
    let again = dev
        .store
        .change(group, &dev.key, key, Change::Expense(expense()), 0);
    assert!(matches!(again, Err(StoreError::Deleted)));
    assert!(matches!(
        dev.store.delete(group, &dev.key, key, 0),
        Err(StoreError::Deleted)
    ));
    // ... but a received higher revision follows the normal rule.
    let back = signed(&alice(), first.id(), 4, DraftContent::Expense(expense()));
    let outcome = dev.receive_one(group, back.to_envelope());
    assert_eq!(
        outcome,
        M::Replaced {
            displaced_own: true
        }
    );
}

/// Section 3: records of others cannot be changed.
#[test]
fn foreign_records_cannot_be_changed() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let foreign = signed(&bob(), ID, 1, DraftContent::Expense(expense()));
    dev.receive_one(group, foreign.to_envelope());
    let key = (key(&bob()), ID);
    let change = dev
        .store
        .change(group, &dev.key, key, Change::Expense(expense()), 0);
    assert!(matches!(change, Err(StoreError::NotAuthor)));
    assert!(matches!(
        dev.store.delete(group, &dev.key, key, 0),
        Err(StoreError::NotAuthor)
    ));
    assert_eq!(dev.store.state(group).unwrap().get(key), Some(&foreign));
}

#[test]
fn members_cannot_be_deleted() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let key = (dev.me(), RecordId::MEMBER);
    assert!(dev.store.delete(group, &dev.key, key, 0).is_err());
    assert!(dev.name_of(group, dev.me()).is_some());
}

/// Invalid input is refused and leaves nothing behind.
#[test]
fn invalid_input_is_not_stored() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let before = dev.digest(group);
    let mut body = expense();
    body.amount = 1;
    let result = dev
        .store
        .create(group, &dev.key, NewRecord::Expense(body), CREATED);
    assert!(matches!(result, Err(StoreError::Sign(_))));
    assert!(
        dev.store
            .rename_member(group, &dev.key, " ", CREATED)
            .is_err()
    );
    assert_eq!(dev.digest(group), before);
}

#[test]
fn revisions_end_without_overflow() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let last = signed_member(&alice(), (1 << 63) - 1, "Last");
    dev.receive_one(group, last.to_envelope());
    let result = dev.store.rename_member(group, &dev.key, "x", CREATED);
    assert!(matches!(result, Err(StoreError::RevisionsExhausted)));
}

/// Section 4.1: with the wrong key the app can only read and sync.
#[test]
fn wrong_signer_can_only_read() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let own = dev.create(group, NewRecord::Expense(expense()));
    let key = (own.author(), own.id());
    let before = dev.digest(group);
    let bob = bob();
    assert!(dev.store.can_sign(&dev.key));
    assert!(!dev.store.can_sign(&bob));
    let store = &mut dev.store;
    let results = [
        store
            .create(group, &bob, NewRecord::Expense(expense()), 0)
            .map(|_| ()),
        store
            .change(group, &bob, key, Change::Expense(expense()), 0)
            .map(|_| ()),
        store.delete(group, &bob, key, 0).map(|_| ()),
        store.rename_member(group, &bob, "x", 0).map(|_| ()),
        store.join(&bob, &invite_named(7, "y"), 0).map(|_| ()),
    ];
    for result in results {
        assert!(matches!(result, Err(StoreError::SignerMismatch)));
    }
    assert_eq!(dev.digest(group), before);
    assert_eq!(dev.store.state(group).unwrap().get(key), Some(&own));
    let other = signed_member(&carol(), 1, "Carol");
    assert_eq!(dev.receive_one(group, other.to_envelope()), M::New);
}

#[test]
fn profile() {
    let mut store = Store::open_in_memory().unwrap();
    assert!(store.profile().is_none());
    let result = store.join(&alice(), &invite(), 0);
    assert!(matches!(result, Err(StoreError::NoProfile)));
    assert!(matches!(
        store.create_profile(&alice(), "\n"),
        Err(StoreError::InvalidName)
    ));
    store.create_profile(&alice(), " Alice ").unwrap();
    assert!(matches!(
        store.create_profile(&bob(), "Bob"),
        Err(StoreError::ProfileExists)
    ));
    store.set_profile_name("Al").unwrap();
    let profile = store.profile().unwrap();
    assert_eq!((profile.name.as_str(), profile.key), ("Al", key(&alice())));
}

// --- Reopening ---

/// Acceptance: unknown kinds and fields survive storing and passing on.
#[test]
fn unknown_data_is_kept_byte_for_byte() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let mut bytes = encode(&payload(2, ID, encode(&expense())));
    bytes[0] += 1; // one more map entry
    bytes.extend_from_slice(&[0x18, 200, 0x82, 0x01, 0x61, b'x']);
    let list = [
        sign_raw(&bob(), bytes),
        sign_raw(
            &bob(),
            encode(&payload(4711, RecordId([5; 16]), vec![0xff, 0])),
        ),
    ];
    assert_eq!(dev.receive(group, &list), [M::New, M::New]);
    drop(dev);

    let store = Store::open(&path).unwrap();
    let dev = Device {
        key: alice(),
        store,
    };
    let kept = dev.envelopes(group);
    let mut carol = Device::joined(carol(), "Carol");
    carol.receive(group, &kept);
    for envelope in &list {
        assert!(kept.contains(envelope));
        assert!(carol.envelopes(group).contains(envelope));
    }
}

#[test]
fn state_survives_reopening() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    dev.create(group, NewRecord::Expense(expense()));
    let gone = dev.create(group, NewRecord::Settlement(settlement()));
    dev.store
        .delete(group, &dev.key, (gone.author(), gone.id()), 0)
        .unwrap();
    let (digest, balances) = (
        dev.digest(group),
        dev.store.state(group).unwrap().balances(),
    );
    drop(dev);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.profile().unwrap().name, "Alice");
    let state = store.state(group).unwrap();
    assert_eq!((state.digest(), state.balances()), (digest, balances));
    assert_eq!(store.info(group).unwrap().name(), "Kreta");
}

/// Acceptance: rebuilt from `records`, the member table is identical.
#[test]
fn member_table_equals_rebuilt_table() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    for (rev, name) in [(2, "Bob 2"), (1, "Bob 1"), (4, "Bob 4"), (3, "Bob 3")] {
        dev.receive_one(group, signed_member(&bob(), rev, name).to_envelope());
    }
    dev.receive_one(group, signed_member(&carol(), 1, "Carol").to_envelope());
    dev.rename(group, "Al");
    let updated = dev.store.stored_members(group).unwrap();
    let from_memory: Vec<_> = dev.store.state(group).unwrap().members().collect();
    dev.store.rebuild_members(group).unwrap();
    let rebuilt = dev.store.stored_members(group).unwrap();
    assert_eq!(updated, rebuilt);
    assert_eq!(updated, from_memory);
    let names: Vec<_> = updated.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["Bob 4", "Al", "Carol"]);
    assert!(updated.iter().all(|m| m.joined_at == CREATED));
}

/// Two programs may use the same database, for example app and CLI.
#[test]
fn changes_of_another_process_are_noticed() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut one, path) = on_disk(&dir);
    let mut two = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    let a = two.create(group, NewRecord::Expense(expense()));
    // Without the reload this would use revision 1 of an unknown record.
    let key = (a.author(), a.id());
    let b = one
        .store
        .change(group, &one.key, key, Change::Expense(expense()), 1)
        .unwrap();
    assert_eq!(b.rev(), 2);
    // The write has loaded the changes, but they are still reported once.
    assert!(one.store.refresh().unwrap());
    assert!(!one.store.refresh().unwrap());
    assert!(two.store.refresh().unwrap());
    assert!(!two.store.refresh().unwrap());
    assert_eq!(one.digest(group), two.digest(group));
}

// --- Failures ---

/// If the commit fails, neither memory nor database change.
#[test]
fn failed_commit_changes_nothing() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let old = dev.create(group, NewRecord::Expense(expense()));
    // Writing a record succeeds, but the deferred reference fails on commit.
    sql(
        &path,
        "CREATE TABLE trap (x BLOB REFERENCES groups DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER t1 AFTER INSERT ON records BEGIN INSERT INTO trap VALUES (x'00'); END;
         CREATE TRIGGER t2 AFTER UPDATE ON records BEGIN INSERT INTO trap VALUES (x'00'); END;",
    );
    dev.store.refresh().unwrap();
    let (digest, members) = (dev.digest(group), dev.store.stored_members(group).unwrap());
    let key = (old.author(), old.id());
    let new = [signed_member(&bob(), 1, "Bob").to_envelope()];
    let store = &mut dev.store;
    let results = [
        store.receive(group, &new, 0).map(|_| ()),
        store
            .create(group, &dev.key, NewRecord::Expense(expense()), 0)
            .map(|_| ()),
        store.delete(group, &dev.key, key, 0).map(|_| ()),
        store.rename_member(group, &dev.key, "x", 0).map(|_| ()),
        store.join(&dev.key, &invite_named(9, "z"), 0).map(|_| ()),
    ];
    for result in results {
        let Err(StoreError::Sqlite(error)) = result else {
            panic!("{result:?}")
        };
        assert!(error.to_string().contains("FOREIGN KEY"), "{error}");
    }
    assert_eq!(dev.digest(group), digest);
    assert_eq!(dev.store.groups().count(), 1);
    assert_eq!(dev.store.stored_members(group).unwrap(), members);
    let fresh = Store::open(&path).unwrap();
    assert_eq!(fresh.state(group).unwrap().digest(), digest);
    assert_eq!(fresh.groups().count(), 1);

    // Once the cause is gone, the same store works again.
    sql(&path, "DROP TRIGGER t1; DROP TRIGGER t2; DROP TABLE trap;");
    assert_eq!(dev.receive(group, &new), [M::New]);
}

/// A damaged record does not count, does not block and is healed by sync.
#[test]
fn damaged_records_are_skipped_and_replaced() {
    let group = scope().id;
    for damage in [
        "payload = zeroblob(length(payload))",
        "row_hash = zeroblob(32)",
        "row_hash = x'00'",
        "sig = x'00'",
        "sig = zeroblob(64)",
        "rev = 7",
        "rev = -1",
        "kind = 3",
        "deleted = 1",
    ] {
        let dir = TempDir::new().unwrap();
        let (mut dev, path) = on_disk(&dir);
        dev.create(group, NewRecord::Expense(expense()));
        let envelope = signed(&bob(), ID, 5, DraftContent::Expense(expense())).to_envelope();
        dev.receive_one(group, envelope.clone());
        let healthy = dev.digest(group);
        drop(dev);
        sql(&path, &format!("UPDATE records SET {damage} WHERE rev = 5"));

        let mut dev = Device {
            key: alice(),
            store: Store::open(&path).unwrap(),
        };
        let state = dev.store.state(group).unwrap();
        assert_eq!(state.damaged(), 1, "{damage}");
        assert_eq!(state.records().count(), 2, "{damage}");
        assert_eq!(state.balances()[&key(&bob())], 667, "{damage}");
        assert_ne!(state.digest(), healthy);
        // Even an older version is better than a damaged one.
        let older = signed(&bob(), ID, 1, DraftContent::Expense(expense())).to_envelope();
        let healed = M::Replaced {
            displaced_own: false,
        };
        assert_eq!(dev.receive_one(group, older), healed, "{damage}");
        assert_eq!(dev.receive_one(group, envelope), healed, "{damage}");
        assert_eq!(dev.digest(group), healthy, "{damage}");
        assert_eq!(dev.store.state(group).unwrap().damaged(), 0);
        drop(dev);
        assert_eq!(
            Store::open(&path).unwrap().state(group).unwrap().digest(),
            healthy
        );
    }
}

/// A record moved to another id or group is damaged as well.
#[test]
fn records_under_a_wrong_key_are_damaged() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let other = dev.join(&invite_named(8, "Other"));
    dev.create(group, NewRecord::Expense(expense()));
    dev.create(group, NewRecord::Expense(expense()));
    drop(dev);
    let hex = other.to_string();
    sql(
        &path,
        &format!(
            "UPDATE records SET group_id = x'{hex}' WHERE id IN
               (SELECT id FROM records WHERE kind = 2 LIMIT 1);
             UPDATE records SET id = x'01' WHERE kind = 2 AND group_id != x'{hex}';"
        ),
    );
    let store = Store::open(&path).unwrap();
    for id in [group, other] {
        let state = store.state(id).unwrap();
        assert_eq!((state.damaged(), state.records().count()), (1, 1));
        assert!(state.balances().is_empty());
    }
}

/// The author is not part of the payload, so only the row hash shows this.
/// Without it Bob's expense would count for a stranger and then twice.
#[test]
fn damaged_author_is_noticed() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let envelope = signed(&bob(), ID, 5, DraftContent::Expense(expense())).to_envelope();
    dev.receive_one(group, envelope.clone());
    let digest = dev.digest(group);
    drop(dev);
    sql(
        &path,
        "UPDATE records SET author = zeroblob(32) WHERE rev = 5",
    );
    let mut dev = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    let state = dev.store.state(group).unwrap();
    assert_eq!((state.damaged(), state.records().count()), (1, 1));
    assert_eq!(dev.receive_one(group, envelope), M::New);
    assert_eq!(dev.digest(group), digest);
    assert_eq!(
        dev.store.state(group).unwrap().balances()[&key(&bob())],
        667
    );
}

/// Looking for changes must not need a lock that another program holds.
#[test]
fn refresh_does_not_wait_for_a_writer() {
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(!dev.store.refresh().unwrap());
    writer.execute_batch("DELETE FROM groups; COMMIT").unwrap();
    assert!(dev.store.refresh().unwrap());
    assert_eq!(dev.store.groups().count(), 0);
}

#[test]
fn settings() {
    let mut store = Store::open_in_memory().unwrap();
    assert_eq!(store.setting("port").unwrap(), None);
    store.set_setting("port", "1").unwrap();
    store.set_setting("port", "2").unwrap();
    assert_eq!(store.setting("port").unwrap().as_deref(), Some("2"));
}

/// The own member record can be renewed even while it is damaged.
#[test]
fn damaged_own_member_can_be_renewed() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    dev.rename(group, "Al");
    drop(dev);
    sql(&path, "UPDATE records SET payload = x'00' WHERE kind = 1");
    let mut dev = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    assert_eq!(dev.name_of(group, dev.me()), None);
    assert!(dev.store.stored_members(group).unwrap().is_empty());
    assert_eq!(dev.rename(group, "Alice").rev(), 3);
    assert_eq!(dev.name_of(group, dev.me()).as_deref(), Some("Alice"));
}

/// A damaged entry in `groups` hides only this group; joining repairs it.
#[test]
fn damaged_group_does_not_block_the_others() {
    let group = scope().id;
    let dir = TempDir::new().unwrap();
    let (mut dev, path) = on_disk(&dir);
    let record = dev.create(group, NewRecord::Expense(expense()));
    let other = dev.join(&invite_named(8, "Other"));
    let digest = dev.digest(group);
    drop(dev);
    sql(
        &path,
        "UPDATE groups SET secret = x'00' WHERE name = 'Kreta'",
    );
    let mut dev = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    assert_eq!(
        dev.store.groups().map(|g| g.id()).collect::<Vec<_>>(),
        [other]
    );
    assert!(matches!(
        dev.store.state(group),
        Err(StoreError::UnknownGroup)
    ));
    assert_eq!(dev.join(&invite()), group);
    assert_eq!(dev.digest(group), digest);
    assert!(
        dev.store
            .state(group)
            .unwrap()
            .get((dev.me(), record.id()))
            .is_some()
    );
}

// --- Opening ---

#[test]
fn newer_database_is_neither_opened_nor_changed() {
    let dir = TempDir::new().unwrap();
    let (dev, path) = on_disk(&dir);
    drop(dev);
    sql(&path, "PRAGMA user_version = 2");
    let before = std::fs::read(&path).unwrap();
    let error = Store::open(&path).unwrap_err();
    assert!(matches!(
        error,
        StoreError::TooNew {
            found: 2,
            supported: 1
        }
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// The newer version may still be only in the write-ahead log.
#[test]
fn newer_version_in_the_log_is_seen() {
    let dir = TempDir::new().unwrap();
    let (dev, path) = on_disk(&dir);
    let newer = Connection::open(&path).unwrap();
    newer.execute_batch("PRAGMA user_version = 2").unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(Store::open(&path), Err(StoreError::TooNew { .. })));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop((dev, newer));
}

#[test]
fn foreign_files_are_left_alone() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("other.db");
    sql(&path, "CREATE TABLE theirs (x)");
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::ForeignDatabase)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let path = dir.path().join("text.db");
    std::fs::write(
        &path,
        "just some text, long enough to be no header".repeat(20),
    )
    .unwrap();
    assert!(Store::open(&path).is_err());
}

/// The database holds group secrets.
#[cfg(unix)]
#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let (dev, path) = on_disk(&dir);
    let mode = |suffix: &str| {
        let file = format!("{}{suffix}", path.display());
        std::fs::metadata(file).unwrap().permissions().mode() & 0o777
    };
    for suffix in ["", "-wal", "-shm"] {
        assert_eq!(mode(suffix), 0o600, "{suffix}");
    }
    // Loose permissions are tightened, also of files left by a crash.
    let loosen = |suffix: &str| {
        let file = format!("{}{suffix}", path.display());
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    ["", "-wal", "-shm"].iter().for_each(|s| loosen(s));
    let second = Store::open(&path).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        assert_eq!(mode(suffix), 0o600, "{suffix}");
    }
    drop((dev, second));
}

#[test]
fn a_given_id_is_used_once() {
    let mut dev = Device::new(alice(), "Alice");
    let g = dev.join(&invite());
    let id = RecordId([9; 16]);
    let new = || NewRecord::Expense(expense());
    let record = dev
        .store
        .create_with_id(g, &dev.key, id, new(), CREATED)
        .unwrap();
    assert_eq!((record.id(), record.rev()), (id, 1));
    let again = dev.store.create_with_id(g, &dev.key, id, new(), CREATED);
    assert!(matches!(again, Err(StoreError::RecordExists)));
}

/// Amounts of an unknown currency could not be shown correctly.
#[test]
fn unknown_currencies_are_refused() {
    let zzz = splitp2p_core::crypto::Currency::parse("ZZZ").unwrap();
    let mut dev = Device::new(alice(), "Alice");
    let created = dev.store.create_group(&dev.key, "G", zzz, vec![], CREATED);
    assert!(matches!(created, Err(StoreError::UnknownCurrency)));
    let secret = splitp2p_core::crypto::GroupSecret::from_bytes([3; 32]);
    let invite = splitp2p_core::invite::Invite::new(secret, zzz, "G", vec![]).unwrap();
    let joined = dev.store.join(&dev.key, &invite, CREATED);
    assert!(matches!(joined, Err(StoreError::UnknownCurrency)));
    let mut observer = Store::open_in_memory().unwrap();
    let joined = observer.join_as_observer(&invite, CREATED);
    assert!(matches!(joined, Err(StoreError::UnknownCurrency)));
    assert_eq!(dev.store.groups().count() + observer.groups().count(), 0);
}
