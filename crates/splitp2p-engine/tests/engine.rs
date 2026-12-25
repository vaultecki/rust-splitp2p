#![allow(clippy::unwrap_used)]
//! The engine as a user interface sees it.

use std::fs;
use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use splitp2p_engine::*;
use tempfile::TempDir;

const LIMIT: Duration = Duration::from_secs(20);

struct App {
    engine: Engine,
    events: Receiver<Event>,
}

fn try_open(dir: &Path, network: Option<Network>) -> Result<App, Error> {
    let (tx, events) = channel();
    let on_event = Box::new(move |event| drop(tx.send(event)));
    let engine = Engine::open(dir, network, on_event)?;
    Ok(App { engine, events })
}

fn open(dir: &TempDir) -> App {
    try_open(dir.path(), None).unwrap()
}

fn local() -> Option<Network> {
    Some(Network {
        mdns: false,
        local_only: true,
    })
}

impl App {
    fn profile(&self, name: &str) {
        let name = name.into();
        self.engine.run(Command::CreateProfile { name }).unwrap();
    }

    fn create_group(&self) -> String {
        let command = Command::CreateGroup {
            name: "WG".into(),
            currency: "EUR".into(),
        };
        let Reply::Group { id, created: true } = self.engine.run(command).unwrap() else {
            panic!()
        };
        id
    }

    fn join(&self, invite: Secret) -> String {
        let command = Command::JoinGroup { invite };
        let Reply::Group { id, .. } = self.engine.run(command).unwrap() else {
            panic!()
        };
        id
    }

    fn me(&self) -> String {
        self.engine.overview().unwrap().profile.unwrap().key
    }

    fn add(&self, group: &str, expense: ExpenseInput) -> RecordRef {
        let group = group.into();
        match self.engine.run(Command::AddExpense { group, expense }) {
            Ok(Reply::Record(record)) => record,
            other => panic!("{other:?}"),
        }
    }

    fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + LIMIT;
        while !done(self) {
            let left = end.saturating_duration_since(Instant::now());
            if self.events.recv_timeout(left).is_err() {
                panic!("timeout: {what}");
            }
        }
    }

    fn address(&self) -> String {
        let end = Instant::now() + LIMIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if let Event::Listening { address } = self.events.recv_timeout(left).unwrap() {
                return address;
            }
        }
    }
}

fn dinner(payer: &str, people: &[&str]) -> ExpenseInput {
    ExpenseInput {
        title: "Essen".into(),
        amount: 1_000,
        payer: payer.into(),
        date: 20_000,
        category: 1,
        split: Split {
            mode: SplitMode::Equal,
            parts: people.iter().map(|p| Part::of(p)).collect(),
        },
        note: None,
    }
}

#[test]
fn life_of_an_expense() {
    let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (a, b) = (open(&a), open(&b));
    a.profile("Alice");
    b.profile("Bob");
    let g = a.create_group();
    assert_eq!(b.join(a.engine.invite(&g).unwrap()), g);
    let (alice, bob) = (a.me(), b.me());

    // Alice enters what Bob paid: the credit is Bob's.
    let record = a.add(&g, dinner(&bob, &[&alice, &bob]));
    let view = a.engine.group(&g).unwrap();
    assert_eq!((view.name.as_str(), view.currency.as_str()), ("WG", "EUR"));
    assert_eq!(view.own_balance(&alice), -500);
    assert_eq!(view.own_balance(&bob), 500);
    assert_eq!(
        view.suggestions,
        [Transfer {
            from: alice.clone(),
            to: bob.clone(),
            amount: 500
        }]
    );
    // Bob is not known yet.
    assert_eq!(view.name_of(&bob), bob[..8]);
    assert_eq!(view.name_of(&alice), "Alice");
    let entry = &view.entries[0];
    assert!(entry.own && entry.rev == 1 && entry.record == record);

    let mut change = dinner(&alice, &[&alice, &bob]);
    change.amount = 999;
    change.note = Some(" Pizza ".into());
    a.engine
        .run(Command::ChangeExpense {
            group: g.clone(),
            record: record.clone(),
            expense: change,
        })
        .unwrap();
    let view = a.engine.group(&g).unwrap();
    assert_eq!(view.entries[0].rev, 2);
    let EntryContent::Expense(expense) = &view.entries[0].content else {
        panic!()
    };
    assert_eq!(expense.note.as_deref(), Some("Pizza"));
    assert_eq!(expense.shares.iter().map(|s| s.amount).sum::<u64>(), 999);
    assert_eq!(expense.split.mode, SplitMode::Equal);

    a.engine
        .run(Command::AddComment {
            group: g.clone(),
            target: record.clone(),
            text: "Lecker".into(),
        })
        .unwrap();
    let view = a.engine.group(&g).unwrap();
    assert_eq!(view.entries[0].comments[0].text, "Lecker");

    a.engine
        .run(Command::DeleteRecord {
            group: g.clone(),
            record: record.clone(),
        })
        .unwrap();
    let view = a.engine.group(&g).unwrap();
    assert!(view.entries.is_empty() && view.suggestions.is_empty());
    let again = a.engine.run(Command::DeleteRecord {
        group: g.clone(),
        record,
    });
    assert_eq!(again.unwrap_err(), Error::Deleted);
}

#[test]
fn settlements_and_split_modes() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    a.profile("Alice");
    let g = a.create_group();
    let (alice, bob, carol) = (a.me(), "bb".repeat(32), "cc".repeat(32));
    let part = |member: &str, value| Part {
        member: member.into(),
        value,
    };
    let modes = [
        (SplitMode::Amounts, [400, 600], [400, 600]),
        (SplitMode::Percent, [2_500, 7_500], [250, 750]),
        (SplitMode::Shares, [1, 3], [250, 750]),
    ];
    for (mode, values, expected) in modes {
        let mut input = dinner(&alice, &[]);
        input.split = Split {
            mode,
            parts: vec![part(&bob, values[0]), part(&carol, values[1])],
        };
        let record = a.add(&g, input.clone());
        let view = a.engine.group(&g).unwrap();
        let entry = view.entries.iter().find(|e| e.record == record).unwrap();
        let EntryContent::Expense(expense) = &entry.content else {
            panic!()
        };
        let amounts: Vec<_> = expense.shares.iter().map(|s| s.amount).collect();
        assert_eq!(amounts, expected);
        // What the view shows can be entered again.
        assert_eq!(expense.split, input.split);
    }
    let mut wrong = dinner(&alice, &[]);
    wrong.split = Split {
        mode: SplitMode::Percent,
        parts: vec![part(&bob, 5_000)],
    };
    let command = |expense| Command::AddExpense {
        group: g.clone(),
        expense,
    };
    let error = a.engine.run(command(wrong.clone())).unwrap_err();
    assert_eq!(error, Error::PercentSum);
    wrong.split.parts = vec![part(&bob, u64::from(u32::MAX) + 10_001)];
    assert_eq!(a.engine.run(command(wrong)).unwrap_err(), Error::PercentSum);
    let mut wrong = dinner(&alice, &[&alice]);
    wrong.title = " ".into();
    let error = a.engine.run(command(wrong)).unwrap_err();
    assert_eq!(error, Error::InvalidField("Title".into()));

    let before = a.engine.group(&g).unwrap().own_balance(&bob);
    a.engine
        .run(Command::AddSettlement {
            group: g.clone(),
            settlement: SettlementInput {
                from: bob.clone(),
                to: alice.clone(),
                amount: 100,
                date: 20_001,
                note: None,
            },
        })
        .unwrap();
    let view = a.engine.group(&g).unwrap();
    assert_eq!(view.own_balance(&bob), before + 100);
    assert_eq!(view.balances.iter().map(|b| b.amount).sum::<i64>(), 0);
}

#[test]
fn equal_names_are_told_apart() {
    let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let a = try_open(a.path(), local()).unwrap();
    let b = try_open(b.path(), local()).unwrap();
    a.profile("Alex");
    b.profile("Alex");
    let g = a.create_group();
    b.join(a.engine.invite(&g).unwrap());
    b.engine.dial(&a.address()).unwrap();
    a.wait("both members", |a| {
        a.engine.group(&g).unwrap().members.len() == 2
    });
    let view = a.engine.group(&g).unwrap();
    for member in &view.members {
        let expected = format!("Alex ({})", &member.key[..8]);
        assert_eq!(view.name_of(&member.key), expected);
    }
}

#[test]
fn two_engines_sync() {
    let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let a = try_open(a.path(), local()).unwrap();
    let b = try_open(b.path(), local()).unwrap();
    // The profiles are created while the network already runs.
    a.profile("Alice");
    b.profile("Bob");
    let g = a.create_group();
    b.engine.dial(&a.address()).unwrap();
    b.join(a.engine.invite(&g).unwrap());
    let record = a.add(&g, dinner(&a.me(), &[&a.me(), &b.me()]));
    b.wait("expense", |b| {
        b.engine.group(&g).unwrap().entries.len() == 1
    });
    // The proof of membership shows who is online.
    b.wait("Alice online", |b| {
        let view = b.engine.group(&g).unwrap();
        view.members.iter().any(|m| m.name == "Alice" && m.online)
    });
    b.wait("time of the sync", |b| {
        b.engine.group(&g).unwrap().last_sync.is_some()
    });
    let foreign = b.engine.run(Command::DeleteRecord {
        group: g.clone(),
        record: record.clone(),
    });
    assert_eq!(foreign.unwrap_err(), Error::NotAuthor);
    let group = g.clone();
    a.engine
        .run(Command::DeleteRecord { group, record })
        .unwrap();
    b.wait("deletion", |b| {
        b.engine.group(&g).unwrap().entries.is_empty()
    });
}

#[test]
fn sending_does_not_wait() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    a.engine
        .send(7, Command::CreateProfile { name: "A".into() });
    a.engine
        .send(8, Command::CreateProfile { name: "B".into() });
    let first = a.events.recv_timeout(LIMIT).unwrap();
    let done = Event::Finished {
        request: 7,
        result: Ok(Reply::Done),
    };
    assert_eq!(first, done);
    let second = a.events.recv_timeout(LIMIT).unwrap();
    let failed = Event::Finished {
        request: 8,
        result: Err(Error::ProfileExists),
    };
    assert_eq!(second, failed);
}

// --- Keys ---

#[test]
fn keys_are_private_files_and_last() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    assert!(!dir.path().join("identity.key").exists());
    a.profile("Alice");
    let me = a.me();
    drop(a);
    let key = dir.path().join("identity.key");
    assert_eq!(fs::read(&key).unwrap().len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(key.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let a = open(&dir);
    assert_eq!(a.me(), me);
    assert!(a.engine.overview().unwrap().writable);
    a.create_group();
}

#[test]
fn a_missing_or_wrong_key_means_read_only() {
    for content in [None, Some(vec![1; 32]), Some(vec![1; 31])] {
        let dir = TempDir::new().unwrap();
        let a = open(&dir);
        a.profile("Alice");
        let g = a.create_group();
        drop(a);
        let key = dir.path().join("identity.key");
        fs::remove_file(&key).unwrap();
        if let Some(content) = &content {
            fs::write(&key, content).unwrap();
        }
        let a = open(&dir);
        assert!(!a.engine.overview().unwrap().writable);
        assert_eq!(a.engine.group(&g).unwrap().members.len(), 1);
        let command = Command::RenameMember {
            group: g,
            name: "X".into(),
        };
        assert_eq!(a.engine.run(command).unwrap_err(), Error::ReadOnly);
        let command = Command::CreateProfile { name: "New".into() };
        assert_eq!(a.engine.run(command).unwrap_err(), Error::ProfileExists);
        // Nothing was created or replaced.
        assert_eq!(fs::read(&key).ok(), content);
    }
}

/// The key was written, but the app ended before the profile was stored.
#[test]
fn an_unused_key_is_taken_over() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("identity.key"), [5; 32]).unwrap();
    let a = open(&dir);
    a.profile("Alice");
    assert_eq!(fs::read(dir.path().join("identity.key")).unwrap(), [5; 32]);
    assert!(a.engine.overview().unwrap().writable);
}

#[test]
fn address_and_port_stay() {
    let dir = TempDir::new().unwrap();
    let first = try_open(dir.path(), local()).unwrap().address();
    let second = try_open(dir.path(), local()).unwrap().address();
    assert_eq!(first, second);
}

// --- Observers and several processes ---

#[test]
fn member_or_observer() {
    let (a, o) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (a, o) = (open(&a), open(&o));
    a.profile("Alice");
    let g = a.create_group();
    let observe = |app: &App| {
        app.engine.run(Command::ObserveGroup {
            invite: a.engine.invite(&g).unwrap(),
        })
    };
    assert_eq!(observe(&a).unwrap_err(), Error::MemberFolder);
    assert!(!a.engine.overview().unwrap().observer);
    observe(&o).unwrap();
    assert!(o.engine.overview().unwrap().observer);
    assert!(o.engine.group(&g).unwrap().members.is_empty());
    let command = Command::CreateProfile { name: "O".into() };
    assert_eq!(o.engine.run(command).unwrap_err(), Error::ObserverFolder);
}

#[test]
fn no_key_for_a_refused_profile() {
    let (a, o) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let member = open(&a);
    member.profile("Alice");
    let g = member.create_group();
    let app = open(&o);
    app.engine
        .run(Command::ObserveGroup {
            invite: member.engine.invite(&g).unwrap(),
        })
        .unwrap();
    let command = Command::CreateProfile { name: "O".into() };
    assert!(app.engine.run(command).is_err());
    assert!(!o.path().join("identity.key").exists());
}

#[test]
fn only_one_network_per_folder() {
    let dir = TempDir::new().unwrap();
    let first = try_open(dir.path(), local()).unwrap();
    let second = try_open(dir.path(), local()).err().unwrap();
    assert_eq!(second, Error::AlreadyRunning);
    // Everything else works next to it.
    let other = open(&dir);
    other.profile("Alice");
    drop(first);
    try_open(dir.path(), local()).unwrap();
}

// --- Input ---

#[test]
fn bad_input_is_an_error() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    let new_group = |currency: &str| Command::CreateGroup {
        name: "G".into(),
        currency: currency.into(),
    };
    assert_eq!(a.engine.run(new_group("EUR")), Err(Error::NoProfile));
    a.profile("Alice");
    assert_eq!(a.engine.run(new_group("eur")), Err(Error::InvalidCurrency));
    for id in ["", "zz", "é", &"é".repeat(16), &"0".repeat(31)] {
        assert_eq!(a.engine.group(id).unwrap_err(), Error::InvalidId);
    }
    let unknown = a.engine.group(&"0".repeat(32));
    assert_eq!(unknown.unwrap_err(), Error::UnknownGroup);
    let invite = Secret("splitp2p://join/abc".into());
    assert_eq!(
        a.engine.run(Command::JoinGroup { invite }),
        Err(Error::InvalidInvite)
    );
    assert_eq!(a.engine.dial("x"), Err(Error::NoNetwork));
    let net = TempDir::new().unwrap();
    let net = try_open(net.path(), local()).unwrap();
    assert_eq!(net.engine.dial("x"), Err(Error::InvalidAddress));
    assert_eq!(
        net.engine.dial("/ip4/127.0.0.1/tcp/1"),
        Err(Error::AddressWithoutPeer)
    );
}

#[test]
fn invites_do_not_show_up_in_debug() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    a.profile("Alice");
    let g = a.create_group();
    let invite = a.engine.invite(&g).unwrap();
    let preview = preview_invite(&invite).unwrap();
    assert_eq!((preview.id.as_str(), preview.name.as_str()), (&*g, "WG"));
    let text = invite.0.clone();
    let shown = format!(
        "{:?} {:?}",
        Command::JoinGroup {
            invite: invite.clone()
        },
        Reply::Invite(invite)
    );
    assert!(!shown.contains(&text[16..30]), "{shown}");
}

#[test]
fn names() {
    let dir = TempDir::new().unwrap();
    let a = open(&dir);
    a.profile("Alice");
    let (g, h) = (a.create_group(), a.create_group());
    a.engine
        .run(Command::SetProfileName {
            name: "Ali".into(),
            groups: vec![g.clone()],
        })
        .unwrap();
    let name = |g: &str| a.engine.group(g).unwrap().members[0].name.clone();
    assert_eq!((name(&g), name(&h)), ("Ali".into(), "Alice".into()));
    a.engine
        .run(Command::RenameGroup {
            group: g.clone(),
            name: "Urlaub".into(),
        })
        .unwrap();
    assert_eq!(a.engine.group(&g).unwrap().name, "Urlaub");
    a.engine
        .run(Command::DeleteGroup { group: g.clone() })
        .unwrap();
    assert_eq!(a.engine.group(&g).unwrap_err(), Error::UnknownGroup);
    assert_eq!(a.engine.overview().unwrap().groups.len(), 1);
}
