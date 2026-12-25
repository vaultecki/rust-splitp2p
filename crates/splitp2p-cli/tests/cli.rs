#![allow(clippy::unwrap_used)]
//! Runs the real program, each device with its own folder.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

const LIMIT: Duration = Duration::from_secs(60);

struct Device(TempDir);

impl Device {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn member(name: &str) -> Self {
        let device = Self::new();
        device.ok(&["profile", "create", name]);
        device
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_splitp2p"));
        command.arg("--data-dir").arg(self.0.path()).args(args);
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The program may end without reading.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        self.ok_with(args, "")
    }

    fn ok_with(&self, args: &[&str], stdin: &str) -> String {
        let output = self.run(args, stdin);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Returns the message for the user.
    fn fails(&self, args: &[&str], stdin: &str) -> String {
        let output = self.run(args, stdin);
        assert!(!output.status.success(), "{args:?} must fail");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("panicked"), "{stderr}");
        stderr
    }

    fn json(&self, args: &[&str]) -> Value {
        let args = [&["--json"], args].concat();
        serde_json::from_str(&self.ok(&args)).unwrap()
    }

    fn create_group(&self) -> String {
        let reply = self.json(&["group", "create", "WG"]);
        reply["group"].as_str().unwrap().to_owned()
    }

    fn invite(&self, group: &str) -> String {
        self.ok(&["group", "invite", group])
    }

    fn me(&self) -> String {
        let status = self.json(&["status"]);
        status["profile"]["key"].as_str().unwrap().to_owned()
    }

    fn entries(&self, group: &str) -> Vec<Value> {
        let view = self.json(&["show", group]);
        view["entries"].as_array().unwrap().clone()
    }

    fn serve(&self, extra: &[&str]) -> Serve {
        let base = ["--json", "serve", "--no-mdns", "--local-only"];
        let mut child = self
            .command(&[&base, extra].concat())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, events) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                let event: Value = serde_json::from_str(&line).unwrap();
                if tx.send(event).is_err() {
                    return;
                }
            }
        });
        let mut serve = Serve {
            child,
            events,
            address: String::new(),
        };
        serve.wait("address", |event| {
            (event["event"] == "listening").then(|| event["address"].as_str().unwrap().to_owned())
        });
        serve
    }
}

struct Serve {
    child: Child,
    events: Receiver<Value>,
    address: String,
}

impl Serve {
    fn wait(&mut self, what: &str, mut check: impl FnMut(&Value) -> Option<String>) {
        let end = Instant::now() + LIMIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let Ok(event) = self.events.recv_timeout(left) else {
                panic!("timeout: {what}");
            };
            if let Some(found) = check(&event) {
                self.address = found;
                return;
            }
        }
    }

    /// Checks after every event of this process.
    fn until(&mut self, what: &str, done: impl Fn() -> bool) {
        let address = self.address.clone();
        if !done() {
            self.wait(what, |_| done().then(|| address.clone()));
        }
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Acceptance: two processes sync creating, changing and deleting.
#[test]
fn two_processes_sync() {
    let (a, b) = (Device::member("Alice"), Device::member("Bob"));
    let g = a.create_group();
    b.ok_with(&["group", "join"], &a.invite(&g));
    let mut serve_a = a.serve(&[]);
    let mut serve_b = b.serve(&["--peer", &serve_a.address]);
    let (alice, bob) = (a.me(), b.me());
    serve_a.until("Bob is known", || {
        let view = a.json(&["show", &g]);
        view["members"].as_array().unwrap().len() == 2
    });

    // The commands run next to `serve` in the same folder.
    let add = [
        "expense", "add", &g, "--title", "Essen", "--amount", "10,00",
    ];
    let reply = a.json(&[&add[..], &["--payer", &bob]].concat());
    let record = reply["record"].as_str().unwrap().to_owned();
    serve_b.until("created", || b.entries(&g).len() == 1);
    let entry = &b.entries(&g)[0];
    assert_eq!(entry["amount"], 1_000);
    assert_eq!(entry["payer"], bob.as_str());
    assert_eq!(entry["author"], alice.as_str());

    a.ok(&["expense", "edit", &g, &record, "--amount", "12.50"]);
    serve_b.until("changed", || b.entries(&g)[0]["amount"] == 1_250);
    let view = b.json(&["show", &g]);
    let balance = |key: &str| {
        let balances = view["balances"].as_array().unwrap();
        let entry = balances.iter().find(|x| x["member"] == key).unwrap();
        entry["amount"].as_i64().unwrap()
    };
    assert_eq!((balance(&bob), balance(&alice)), (625, -625));

    a.ok(&["delete", &g, &record]);
    serve_b.until("deleted", || b.entries(&g).is_empty());
}

/// Alice and Bob never meet, the observer is always there.
#[test]
fn an_observer_mediates() {
    let (a, b, o) = (
        Device::member("Alice"),
        Device::member("Bob"),
        Device::new(),
    );
    let g = a.create_group();
    let invite = a.invite(&g);
    b.ok_with(&["group", "join"], &invite);
    o.ok_with(&["group", "join", "--observer"], &invite);
    a.ok(&["expense", "add", &g, "--title", "Taxi", "--amount", "20"]);
    let mut serve_o = o.serve(&["--observer"]);
    let peer = ["--peer".to_owned(), serve_o.address.clone()];
    let peer = [peer[0].as_str(), peer[1].as_str()];
    {
        let _serve_a = a.serve(&peer);
        serve_o.until("the observer has it", || o.entries(&g).len() == 1);
    }
    let mut serve_b = b.serve(&peer);
    serve_b.until("Bob has it", || b.entries(&g).len() == 1);
    // The observer never became a member.
    let view = b.json(&["show", &g]);
    assert_eq!(view["members"].as_array().unwrap().len(), 2);

    let message = o.fails(&["profile", "create", "O"], "");
    assert!(message.contains("Beobachter"), "{message}");
    let message = a.fails(&["serve", "--observer"], "");
    assert!(message.contains("Mitglied"), "{message}");
    let message = a.fails(&["group", "join", "--observer"], &invite);
    assert!(message.contains("Mitglied"), "{message}");
    let message = o.fails(&["serve"], "");
    assert!(message.contains("--observer"), "{message}");
}

#[test]
fn a_second_serve_is_refused() {
    let a = Device::member("Alice");
    let _serve = a.serve(&[]);
    let message = a.fails(&["serve", "--no-mdns", "--local-only"], "");
    assert!(message.contains("läuft bereits"), "{message}");
}

#[test]
fn invites_come_from_stdin_only() {
    let (a, b) = (Device::member("Alice"), Device::member("Bob"));
    let g = a.create_group();
    let invite = a.invite(&g);
    assert!(invite.starts_with("splitp2p://join/"));
    // As an argument it is refused, and not repeated in the message either.
    let message = b.fails(&["group", "join", invite.trim()], "");
    assert!(!message.contains(&invite[20..40]), "{message}");
    let message = b.fails(&["group", "join"], "splitp2p://join/zzz\n");
    assert!(message.contains("Einladung"), "{message}");
    b.fails(&["group", "join"], "");
    b.fails(&["group", "join"], &"x".repeat(1_000_000));
    b.ok_with(&["group", "join"], &invite);
    // Joining twice opens the group.
    b.ok_with(&["group", "join"], &invite);
    let status = b.json(&["status"]);
    assert_eq!(status["groups"].as_array().unwrap().len(), 1);
}

#[test]
fn selection_by_prefix_never_by_name() {
    let a = Device::member("Alice");
    let g = a.create_group();
    a.ok(&["show", &g[..6]]);
    let message = a.fails(&["show", "WG"], "");
    assert!(message.contains("Kennung"), "{message}");
    a.fails(&["show", ""], "");
    let add = ["expense", "add", &g, "--title", "x", "--amount", "1"];
    a.fails(&[&add[..], &["--payer", "Alice"]].concat(), "");
    a.ok(&[&add[..], &["--payer", &a.me()[..8]]].concat());
    let other = a.create_group();
    // Every group matches the common prefix, if there is one.
    let same = g.bytes().zip(other.bytes()).take_while(|(x, y)| x == y);
    a.fails(&["show", &g[..same.count()]], "");
}

#[test]
fn split_modes_and_amounts() {
    let (a, b) = (Device::member("Alice"), Device::member("Bob"));
    let g = a.create_group();
    let (alice, bob) = (a.me(), b.me());
    let add = |amount: &str, mode: &str, x: &str, y: &str| {
        let (x, y) = (format!("{alice}={x}"), format!("{bob}={y}"));
        a.run(
            &[
                "--json", "expense", "add", &g, "--title", "T", "--amount", amount, "--split",
                mode, "--for", &x, "--for", &y,
            ],
            "",
        )
    };
    let shares = |output: Output| {
        assert!(output.status.success());
        let id = serde_json::from_slice::<Value>(&output.stdout).unwrap()["record"].clone();
        let entries = a.entries(&g);
        let entry = entries.iter().find(|e| e["id"] == id).unwrap().clone();
        let shares = entry["shares"].as_array().unwrap().clone();
        let of = |key: &str| {
            let share = shares.iter().find(|s| s["member"] == key).unwrap();
            share["amount"].as_u64().unwrap()
        };
        (of(&alice), of(&bob))
    };
    assert_eq!(shares(add("10", "amounts", "4", "6,00")), (400, 600));
    assert_eq!(shares(add("10", "percent", "25", "75")), (250, 750));
    assert_eq!(shares(add("10", "percent", "33,33", "66.67")), (333, 667));
    assert_eq!(shares(add("10", "shares", "1", "3")), (250, 750));
    let bad = [
        ("10", "amounts", "4", "5"),
        ("10", "percent", "25", "74"),
        ("1.000,00", "shares", "1", "1"),
        ("-5", "shares", "1", "1"),
        ("0", "shares", "1", "1"),
        ("10", "shares", "1", "x"),
    ];
    for (amount, mode, x, y) in bad {
        assert!(!add(amount, mode, x, y).status.success(), "{amount} {mode}");
    }
    // A changed amount keeps the split, except for fixed amounts.
    let id = |output: Output| {
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        reply["record"].as_str().unwrap().to_owned()
    };
    let fixed = id(add("10", "amounts", "4", "6"));
    a.fails(&["expense", "edit", &g, &fixed, "--amount", "11"], "");
    a.ok(&["expense", "edit", &g, &fixed, "--title", "Neu"]);
    let ratio = id(add("10", "shares", "1", "3"));
    a.ok(&["expense", "edit", &g, &ratio, "--amount", "20"]);
}

#[test]
fn settlements_comments_and_text_output() {
    let (a, b) = (Device::member("Alice"), Device::member("Bob"));
    let g = a.create_group();
    let bob = b.me();
    a.ok(&[
        "expense",
        "add",
        &g,
        "--title",
        "Kino",
        "--amount",
        "20",
        "--date",
        "2026-12-24",
        "--for",
        &bob,
        "--for",
        &a.me(),
    ]);
    let text = a.ok(&["show", &g]);
    for part in ["Kino", "20,00 EUR", "24.12.2026", "Alice", &bob[..8]] {
        assert!(text.contains(part), "{part} in {text}");
    }
    let text = a.ok(&["balance", &g]);
    assert!(text.contains("+10,00") && text.contains("-10,00"), "{text}");
    let reply = a.json(&[
        "settlement",
        "add",
        &g,
        "--from",
        &bob,
        "--to",
        &a.me(),
        "--amount",
        "10",
    ]);
    let record = reply["record"].as_str().unwrap().to_owned();
    a.ok(&["settlement", "edit", &g, &record, "--note", "bar"]);
    let comment = a.json(&["comment", "add", &g, &record, "Danke"]);
    let comment = comment["record"].as_str().unwrap();
    a.ok(&["comment", "edit", &g, comment, "Danke!"]);
    assert!(a.ok(&["show", &g]).contains("Danke!"));
    a.ok(&["delete", &g, comment]);
    let view = a.json(&["balance", &g]);
    let balances = view["balances"].as_array().unwrap();
    assert!(balances.iter().all(|b| b["amount"] == 0));
    assert!(view["suggestions"].as_array().unwrap().is_empty());
}

#[test]
fn groups_and_names() {
    let a = Device::new();
    let message = a.fails(&["group", "create", "WG"], "");
    assert!(message.contains("profile create"), "{message}");
    a.ok(&["profile", "create", "Alice"]);
    let (g, h) = (a.create_group(), a.create_group());
    a.ok(&["group", "rename", &g, "Urlaub"]);
    a.ok(&["profile", "rename", "Ali", "--group", &g]);
    let name = |g: &str| a.json(&["show", g])["members"][0]["name"].clone();
    assert_eq!((name(&g), name(&h)), ("Ali".into(), "Alice".into()));
    let message = a.fails(&["group", "delete", &g], "");
    assert!(message.contains("--yes"), "{message}");
    a.ok(&["group", "delete", &g, "--yes"]);
    assert_eq!(a.json(&["status"])["groups"].as_array().unwrap().len(), 1);
}

#[test]
fn without_its_key_the_folder_is_read_only() {
    let a = Device::member("Alice");
    let g = a.create_group();
    std::fs::remove_file(a.0.path().join("identity.key")).unwrap();
    a.ok(&["show", &g]);
    let message = a.fails(&["expense", "add", &g, "--title", "x", "--amount", "1"], "");
    assert!(message.contains("identity.key"), "{message}");
    assert!(!a.0.path().join("identity.key").exists());
}

/// Section 9: the usual place of each system, used without `--data-dir`.
#[test]
fn default_folder() {
    let home = TempDir::new().unwrap();
    let run = |variable: Option<(&str, &std::path::Path)>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_splitp2p"));
        command
            .env("HOME", home.path())
            .env_remove("XDG_DATA_HOME")
            .env("APPDATA", home.path().join("Roaming"))
            .envs(variable)
            .args(["profile", "create", "Alice"]);
        assert!(command.output().unwrap().status.success());
    };
    run(None);
    let expected = if cfg!(windows) {
        "Roaming/splitp2p"
    } else if cfg!(target_os = "macos") {
        "Library/Application Support/splitp2p"
    } else {
        ".local/share/splitp2p"
    };
    assert!(home.path().join(expected).join("splitp2p.db").exists());
    if cfg!(target_os = "linux") {
        let other = home.path().join("xdg");
        run(Some(("XDG_DATA_HOME", &other)));
        assert!(other.join("splitp2p/splitp2p.db").exists());
    }
}

#[test]
fn currencies() {
    let a = Device::member("Alice");
    let message = a.fails(&["group", "create", "WG", "--currency", "EUX"], "");
    assert!(message.contains("ISO 4217"), "{message}");
    // A group of a newer version with the currency ZZZ.
    let invite =
        "splitp2p://join/pABYIAUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFAWNaWloCYUcDgFV9G9k
";
    let message = a.fails(&["group", "join"], invite);
    assert!(message.contains("aktualisiere"), "{message}");
    let create = ["group", "create", "WG", "--currency", "KWD"];
    let g = a.json(&create)["group"].as_str().unwrap().to_owned();
    a.ok(&["expense", "add", &g, "--title", "T", "--amount", "1,234"]);
    assert_eq!(a.entries(&g)[0]["amount"], 1_234);
    assert!(a.ok(&["show", &g]).contains("1,234 KWD"));
}

/// These two time zones are 26 hours apart, so their dates always differ.
#[cfg(unix)]
#[test]
fn today_follows_the_time_zone() {
    let a = Device::member("Alice");
    let g = a.create_group();
    let now = || std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    for (zone, offset) in [("EAST-14", 14), ("WEST+12", -12)] {
        let expected = || {
            let days = (i64::try_from(now()).unwrap() + offset * 3_600) / 86_400;
            splitp2p_engine::input::format_date(i32::try_from(days).unwrap())
        };
        let before = expected();
        let output = a
            .command(&[
                "--json", "expense", "add", &g, "--title", zone, "--amount", "1",
            ])
            .env("TZ", zone)
            .output()
            .unwrap();
        assert!(output.status.success());
        let entries = a.entries(&g);
        let entry = entries.iter().find(|e| e["title"] == zone).unwrap();
        // Midnight may pass in between.
        assert!(entry["date"] == before.as_str() || entry["date"] == expected().as_str());
    }
}
