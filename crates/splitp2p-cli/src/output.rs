//! Snapshots as text and as JSON.

use std::fmt::Write;

use serde_json::{Value, json};
use splitp2p_engine::input::{format_amount, format_date};
use splitp2p_engine::{EntryContent, EntryView, Event, GroupView, Overview, Reply, SplitMode};

use crate::text;

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

// --- JSON: full ids, amounts in the smallest unit ---

pub fn reply_json(reply: &Reply) -> Value {
    match reply {
        Reply::Done => json!({"ok": true}),
        Reply::Group { id, created } => json!({"group": id, "created": created}),
        Reply::Record(record) => json!({"record": record.id, "author": record.author}),
        Reply::Overview(overview) => overview_json(overview),
        Reply::View(view) => group_json(view),
        Reply::Invite(invite) => json!({"invite": invite.0}),
    }
}

pub fn overview_json(overview: &Overview) -> Value {
    let groups = overview.groups.iter().map(|g| {
        json!({
            "id": g.id, "name": g.name, "currency": g.currency, "own_balance": g.own_balance,
        })
    });
    let profile = overview.profile.as_ref();
    json!({
        "profile": profile.map(|p| json!({"key": p.key, "name": p.name})),
        "writable": overview.writable,
        "observer": overview.observer,
        "groups": groups.collect::<Vec<_>>(),
    })
}

pub fn balance_json(view: &GroupView) -> Value {
    let balances = view.balances.iter();
    let suggestions = view.suggestions.iter();
    json!({
        "group": view.id,
        "currency": view.currency,
        "balances": balances
            .map(|b| json!({"member": b.member, "amount": b.amount}))
            .collect::<Vec<_>>(),
        "suggestions": suggestions
            .map(|t| json!({"from": t.from, "to": t.to, "amount": t.amount}))
            .collect::<Vec<_>>(),
    })
}

pub fn group_json(view: &GroupView) -> Value {
    let mut value = balance_json(view);
    let members = view
        .members
        .iter()
        .map(|m| json!({"key": m.key, "name": m.name, "joined_at": m.joined_at}));
    value["name"] = json!(view.name);
    value["members"] = members.collect();
    value["entries"] = view.entries.iter().map(entry_json).collect();
    value["damaged"] = json!(view.damaged);
    value
}

fn entry_json(entry: &EntryView) -> Value {
    let comments = entry.comments.iter().map(|c| {
        json!({
            "id": c.record.id, "author": c.record.author, "rev": c.rev,
            "created_at": c.created_at, "updated_at": c.updated_at, "text": c.text,
        })
    });
    let mut value = match &entry.content {
        EntryContent::Expense(e) => json!({
            "kind": "expense", "title": e.title, "amount": e.amount, "payer": e.payer,
            "date": format_date(e.date), "category": e.category, "note": e.note,
            "split": match e.split.mode {
                SplitMode::Equal => "equal",
                SplitMode::Amounts => "amounts",
                SplitMode::Percent => "percent",
                SplitMode::Shares => "shares",
            },
            "shares": e.shares.iter()
                .map(|s| json!({"member": s.member, "amount": s.amount}))
                .collect::<Vec<_>>(),
        }),
        EntryContent::Settlement(s) => json!({
            "kind": "settlement", "from": s.from, "to": s.to, "amount": s.amount,
            "date": format_date(s.date), "note": s.note,
        }),
    };
    value["id"] = json!(entry.record.id);
    value["author"] = json!(entry.record.author);
    value["rev"] = json!(entry.rev);
    value["created_at"] = json!(entry.created_at);
    value["updated_at"] = json!(entry.updated_at);
    value["comments"] = comments.collect();
    value
}

pub fn event_json(event: &Event) -> Option<Value> {
    Some(match event {
        Event::Listening { address } => json!({"event": "listening", "address": address}),
        Event::Reloaded => json!({"event": "reloaded"}),
        Event::GroupChanged { group } => json!({"event": "changed", "group": group}),
        Event::Synced { group } => json!({"event": "synced", "group": group}),
        Event::PeersChanged { group } => json!({"event": "peers", "group": group}),
        Event::GroupFull { group } => json!({"event": "full", "group": group}),
        Event::OwnReplaced { group, record } => json!({
            "event": "own_replaced", "group": group, "record": record.id,
        }),
        Event::Finished { .. } => return None,
    })
}

// --- Text ---

pub fn reply(reply: &Reply) -> String {
    match reply {
        Reply::Done => "Erledigt.".into(),
        Reply::Group { id, created: true } => format!("Gruppe {id} hinzugefügt."),
        Reply::Group { id, .. } => format!("Gruppe {id} ist schon vorhanden."),
        Reply::Record(record) => format!("Eintrag {} gespeichert.", record.id),
        Reply::Overview(value) => overview(value),
        Reply::View(view) => group(view),
        Reply::Invite(invite) => invite.0.clone(),
    }
}

// Writing to a string cannot fail.
macro_rules! line {
    ($out:expr, $($arg:tt)*) => { let _ = writeln!($out, $($arg)*); };
}

pub fn overview(overview: &Overview) -> String {
    let mut out = String::new();
    match &overview.profile {
        Some(profile) => {
            line!(out, "Profil: {} ({})", profile.name, short(&profile.key));
        }
        None if overview.observer => {
            line!(out, "Beobachter ohne Profil");
        }
        None => {
            line!(out, "Noch kein Profil");
        }
    }
    for group in &overview.groups {
        let balance = signed(group.own_balance, &group.currency);
        line!(out, "{}  {}  {balance}", short(&group.id), group.name);
    }
    out.trim_end().to_owned()
}

/// With an explicit plus: positive means that the person gets money.
fn signed(amount: i64, currency: &str) -> String {
    let sign = if amount > 0 { "+" } else { "" };
    format!("{sign}{}", money(amount, currency))
}

fn money(amount: i64, currency: &str) -> String {
    // Groups with an unknown currency cannot be added.
    let amount = format_amount(amount, currency).unwrap_or_else(|| "?".into());
    format!("{amount} {currency}")
}

fn money_u(amount: u64, currency: &str) -> String {
    money(i64::try_from(amount).unwrap_or(i64::MAX), currency)
}

pub fn balance(view: &GroupView) -> String {
    let mut out = String::from("Salden\n");
    for balance in &view.balances {
        let amount = signed(balance.amount, &view.currency);
        line!(out, "  {}: {amount}", view.name_of(&balance.member));
    }
    if !view.suggestions.is_empty() {
        line!(out, "Vorschläge zum Ausgleich");
    }
    for t in &view.suggestions {
        let (from, to) = (view.name_of(&t.from), view.name_of(&t.to));
        line!(
            out,
            "  {from} an {to}: {}",
            money_u(t.amount, &view.currency)
        );
    }
    out.trim_end().to_owned()
}

pub fn group(view: &GroupView) -> String {
    let mut out = format!("{} ({})\n", view.name, short(&view.id));
    line!(out, "Mitglieder");
    for member in &view.members {
        line!(out, "  {}  {}", short(&member.key), member.name);
    }
    line!(out, "Einträge");
    for entry in &view.entries {
        add_entry(&mut out, view, entry);
    }
    if view.damaged > 0 {
        line!(out, "{} beschädigte Einträge fehlen", view.damaged);
    }
    out + &balance(view)
}

fn add_entry(out: &mut String, view: &GroupView, entry: &EntryView) {
    let id = short(&entry.record.id);
    let author = view.name_of(&entry.record.author);
    let edited = if entry.rev > 1 {
        format!(", bearbeitet am {}", text::day(entry.updated_at))
    } else {
        String::new()
    };
    let note = match &entry.content {
        EntryContent::Expense(e) => {
            let (date, amount) = (text::date(e.date), money_u(e.amount, &view.currency));
            line!(out, "  {id}  {date}  {}  {amount}", e.title);
            let payer = view.name_of(&e.payer);
            let category = text::category(e.category);
            line!(
                out,
                "            {category}, bezahlt von {payer}, erfasst von {author}{edited}"
            );
            let shares = e.shares.iter().map(|s| {
                let amount = money_u(s.amount, &view.currency);
                format!("{} {amount}", view.name_of(&s.member))
            });
            line!(out, "            {}", shares.collect::<Vec<_>>().join("; "));
            &e.note
        }
        EntryContent::Settlement(s) => {
            let (date, amount) = (text::date(s.date), money_u(s.amount, &view.currency));
            let (from, to) = (view.name_of(&s.from), view.name_of(&s.to));
            line!(out, "  {id}  {date}  Zahlung von {from} an {to}  {amount}");
            line!(out, "            erfasst von {author}{edited}");
            &s.note
        }
    };
    let indented = |text: &str| text.replace('\n', "\n              ");
    if let Some(note) = note {
        line!(out, "            Notiz: {}", indented(note));
    }
    for comment in &entry.comments {
        let (id, author) = (
            short(&comment.record.id),
            view.name_of(&comment.record.author),
        );
        line!(out, "    {id}  {author}: {}", indented(&comment.text));
    }
}
