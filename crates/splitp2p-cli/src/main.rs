//! Command line for tests and for a node that always runs (section 11.2).

mod args;
mod output;
mod text;

use std::io::{BufRead, IsTerminal, Read, Write, stdin, stdout};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::channel;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde_json::Value;
use splitp2p_engine::input::{parse_amount, parse_date};
use splitp2p_engine::{
    Command, Engine, EntryContent, Error, ExpenseInput, ExpenseView, GroupView, Network, Part,
    RecordRef, Secret, SettlementInput, Split, SplitMode, default_data_dir, preview_invite,
};

use args::{
    Action, Cli, CommentAction, ExpenseAction, ExpenseFields, GroupAction, Mode, ProfileAction,
    ServeArgs, SettlementAction,
};

/// A message for the user.
struct Failure(String);

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self(text::error(&error))
    }
}

impl From<&str> for Failure {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn main() -> ExitCode {
    // Checked first, because clap would repeat the secret in its message.
    if std::env::args_os().any(|a| a.to_string_lossy().contains("splitp2p://")) {
        eprintln!("{}", text::INVITE_AS_ARGUMENT);
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => tracing_subscriber::filter::LevelFilter::WARN,
        1 => tracing_subscriber::filter::LevelFilter::INFO,
        _ => tracing_subscriber::filter::LevelFilter::DEBUG,
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .init();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(message)) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let dir = data_dir(cli.data_dir)?;
    let engine = Engine::open(&dir, None, Box::new(|_| {}))?;
    if let Action::Serve(args) = cli.action {
        let overview = engine.overview()?;
        match (&overview.profile, args.observer) {
            (Some(_), true) => return Err(Error::MemberFolder.into()),
            (None, false) if overview.observer => return Err(text::SERVE_AS_OBSERVER.into()),
            (None, false) => return Err(Error::NoProfile.into()),
            (Some(_), false) if !overview.writable => eprintln!("{}", text::READ_ONLY),
            _ => {}
        }
        drop(engine);
        return serve(&dir, &args, cli.json);
    }
    let client = Client { engine };
    let (as_text, as_json) = match cli.action {
        // Both show parts of a snapshot.
        Action::Balance { group } => {
            let view = client.view(&group)?;
            (output::balance(&view), output::balance_json(&view))
        }
        action => {
            let command = client.command(action)?;
            let reply = client.engine.run(command)?;
            (output::reply(&reply), output::reply_json(&reply))
        }
    };
    if cli.json {
        print(&as_json.to_string());
    } else {
        print(&as_text);
    }
    Ok(())
}

/// Unlike `println!` this does not mind if nobody reads the output any more:
/// a node that runs for weeks does not need a reader.
fn print(line: &str) {
    let mut out = stdout().lock();
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

fn data_dir(given: Option<PathBuf>) -> Result<PathBuf> {
    let dir = given.or_else(default_data_dir);
    dir.ok_or_else(|| text::NO_DATA_DIR.into())
}

fn serve(dir: &std::path::Path, args: &ServeArgs, json: bool) -> Result<()> {
    let (tx, events) = channel();
    let network = Network {
        mdns: !args.no_mdns,
        local_only: args.local_only,
    };
    let on_event = Box::new(move |event| drop(tx.send(event)));
    let engine = Engine::open(dir, Some(network), on_event)?;
    for peer in &args.peers {
        engine.dial(peer)?;
    }
    for event in events {
        let line = if json {
            output::event_json(&event).map(|v: Value| v.to_string())
        } else {
            text::event(&event)
        };
        if let Some(line) = line {
            print(&line);
        }
    }
    Ok(())
}

/// Reads one line. Longer input than any invitation is cut off and invalid.
fn read_invite() -> Result<Secret> {
    let stdin = stdin();
    if stdin.is_terminal() {
        eprintln!("{}", text::JOIN_PROMPT);
    }
    let mut line = String::new();
    let mut input = stdin.lock().take(10_000);
    input.read_line(&mut line).map_err(|_| text::STDIN)?;
    Ok(Secret(line))
}

fn today() -> i32 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i32::try_from(unix.as_secs() / 86_400).unwrap_or(0)
}

/// The one id that starts with `prefix`.
fn select<T>(
    what: &str,
    prefix: &str,
    items: impl IntoIterator<Item = T>,
    id: impl Fn(&T) -> &str,
) -> Result<T> {
    let prefix = prefix.to_ascii_lowercase();
    let mut found = items.into_iter().filter(|i| id(i).starts_with(&prefix));
    match (prefix.is_empty(), found.next(), found.next()) {
        (false, Some(item), None) => Ok(item),
        (false, Some(_), Some(_)) => Err(Failure(text::ambiguous_prefix(what, &prefix))),
        _ => Err(Failure(text::unknown_prefix(what, &prefix))),
    }
}

struct Client {
    engine: Engine,
}

impl Client {
    fn group(&self, prefix: &str) -> Result<String> {
        let groups = self.engine.overview()?.groups;
        Ok(select("Die Gruppe", prefix, groups, |g| &g.id)?.id)
    }

    fn view(&self, prefix: &str) -> Result<GroupView> {
        Ok(self.engine.group(&self.group(prefix)?)?)
    }

    fn me(&self) -> Result<String> {
        let profile = self.engine.overview()?.profile;
        Ok(profile.ok_or(Error::NoProfile)?.key)
    }

    fn command(&self, action: Action) -> Result<Command> {
        Ok(match action {
            Action::Status => Command::GetOverview,
            Action::Show { group } => Command::GetGroup {
                group: self.group(&group)?,
            },
            Action::Profile(ProfileAction::Create { name }) => Command::CreateProfile { name },
            Action::Profile(ProfileAction::Rename { name, groups }) => Command::SetProfileName {
                name,
                groups: groups
                    .iter()
                    .map(|g| self.group(g))
                    .collect::<Result<_>>()?,
            },
            Action::Group(action) => self.group_command(action)?,
            Action::Expense(action) => self.expense_command(action)?,
            Action::Settlement(action) => self.settlement_command(action)?,
            Action::Comment(CommentAction::Add {
                group,
                record,
                text,
            }) => {
                let view = self.view(&group)?;
                Command::AddComment {
                    target: entry(&view, &record)?.0,
                    group: view.id,
                    text,
                }
            }
            Action::Comment(CommentAction::Edit {
                group,
                record,
                text,
            }) => {
                let view = self.view(&group)?;
                Command::ChangeComment {
                    record: any_record(&view, &record)?,
                    group: view.id,
                    text,
                }
            }
            Action::Delete { group, record } => {
                let view = self.view(&group)?;
                Command::DeleteRecord {
                    record: any_record(&view, &record)?,
                    group: view.id,
                }
            }
            // Handled by the caller.
            Action::Balance { .. } | Action::Serve(_) => return Err(Error::Internal.into()),
        })
    }

    fn group_command(&self, action: GroupAction) -> Result<Command> {
        Ok(match action {
            GroupAction::Create { name, currency } => Command::CreateGroup { name, currency },
            GroupAction::Join { observer } => {
                let invite = read_invite()?;
                let preview = preview_invite(&invite)?;
                eprintln!("Gruppe „{}“, Währung {}", preview.name, preview.currency);
                for server in preview.servers {
                    eprintln!("Server {server}");
                }
                if observer {
                    Command::ObserveGroup { invite }
                } else {
                    Command::JoinGroup { invite }
                }
            }
            GroupAction::Invite { group } => {
                eprintln!("{}", text::INVITE_WARNING);
                let group = self.group(&group)?;
                Command::GetInvite { group }
            }
            GroupAction::Rename { group, name } => Command::RenameGroup {
                group: self.group(&group)?,
                name,
            },
            GroupAction::Delete { group, yes } => {
                let group = self.group(&group)?;
                if !yes {
                    return Err(text::CONFIRM_DELETE.into());
                }
                Command::DeleteGroup { group }
            }
        })
    }

    fn expense_command(&self, action: ExpenseAction) -> Result<Command> {
        match action {
            ExpenseAction::Add {
                group,
                title,
                amount,
                fields,
            } => {
                let view = self.view(&group)?;
                let everybody = view.members.iter().map(|m| Part::of(&m.key)).collect();
                let split = parse_split(&view, &fields)?.unwrap_or(Split {
                    mode: SplitMode::Equal,
                    parts: everybody,
                });
                let expense = ExpenseInput {
                    title,
                    amount: amount_of(&view, &amount)?,
                    payer: match &fields.payer {
                        Some(payer) => person(&view, payer)?,
                        None => self.me()?,
                    },
                    date: date(fields.date.as_deref())?.unwrap_or_else(today),
                    category: fields.category.unwrap_or(0),
                    split,
                    note: fields.note,
                };
                let group = view.id;
                Ok(Command::AddExpense { group, expense })
            }
            ExpenseAction::Edit {
                group,
                record,
                title,
                amount,
                fields,
            } => {
                let view = self.view(&group)?;
                let (record, content) = entry(&view, &record)?;
                let EntryContent::Expense(old) = content else {
                    return Err(text::NOT_AN_EXPENSE.into());
                };
                let ExpenseView { split, .. } = old;
                let expense = ExpenseInput {
                    title: title.unwrap_or(old.title),
                    amount: match &amount {
                        Some(amount) => amount_of(&view, amount)?,
                        None => old.amount,
                    },
                    payer: match &fields.payer {
                        Some(payer) => person(&view, payer)?,
                        None => old.payer,
                    },
                    date: date(fields.date.as_deref())?.unwrap_or(old.date),
                    category: fields.category.unwrap_or(old.category),
                    split: parse_split(&view, &fields)?.unwrap_or(split),
                    note: fields.note.or(old.note),
                };
                Ok(Command::ChangeExpense {
                    group: view.id,
                    record,
                    expense,
                })
            }
        }
    }

    fn settlement_command(&self, action: SettlementAction) -> Result<Command> {
        match action {
            SettlementAction::Add {
                group,
                to,
                amount,
                fields,
            } => {
                let view = self.view(&group)?;
                let settlement = SettlementInput {
                    from: match &fields.from {
                        Some(from) => person(&view, from)?,
                        None => self.me()?,
                    },
                    to: person(&view, &to)?,
                    amount: amount_of(&view, &amount)?,
                    date: date(fields.date.as_deref())?.unwrap_or_else(today),
                    note: fields.note,
                };
                Ok(Command::AddSettlement {
                    group: view.id,
                    settlement,
                })
            }
            SettlementAction::Edit {
                group,
                record,
                to,
                amount,
                fields,
            } => {
                let view = self.view(&group)?;
                let (record, content) = entry(&view, &record)?;
                let EntryContent::Settlement(old) = content else {
                    return Err(text::NOT_A_SETTLEMENT.into());
                };
                let person_or = |given: Option<&String>, old| match given {
                    Some(given) => person(&view, given),
                    None => Ok(old),
                };
                let settlement = SettlementInput {
                    from: person_or(fields.from.as_ref(), old.from)?,
                    to: person_or(to.as_ref(), old.to)?,
                    amount: match &amount {
                        Some(amount) => amount_of(&view, amount)?,
                        None => old.amount,
                    },
                    date: date(fields.date.as_deref())?.unwrap_or(old.date),
                    note: fields.note.or(old.note),
                };
                Ok(Command::ChangeSettlement {
                    group: view.id,
                    record,
                    settlement,
                })
            }
        }
    }
}

fn entry(view: &GroupView, prefix: &str) -> Result<(RecordRef, EntryContent)> {
    let entry = select("Den Eintrag", prefix, &view.entries, |e| &e.record.id)?;
    Ok((entry.record.clone(), entry.content.clone()))
}

/// Expenses, settlements and comments.
fn any_record(view: &GroupView, prefix: &str) -> Result<RecordRef> {
    let records = view.entries.iter().flat_map(|e| {
        let comments = e.comments.iter().map(|c| &c.record);
        std::iter::once(&e.record).chain(comments)
    });
    select("Den Eintrag", prefix, records, |r| &r.id).cloned()
}

/// A member, or somebody whose member record has not arrived yet. A complete
/// key is always accepted.
fn person(view: &GroupView, prefix: &str) -> Result<String> {
    let is_key = prefix.len() == 64 && prefix.bytes().all(|b| b.is_ascii_hexdigit());
    if is_key {
        return Ok(prefix.to_ascii_lowercase());
    }
    let members = view.members.iter().map(|m| &m.key);
    let others = view.balances.iter().map(|b| &b.member);
    let others = others.filter(|key| view.members.iter().all(|m| m.key != **key));
    select("Die Person", prefix, members.chain(others), |k| k).cloned()
}

fn amount_of(view: &GroupView, text: &str) -> Result<u64> {
    parse_amount(text, &view.currency).ok_or_else(|| text::AMOUNT.into())
}

fn date(text: Option<&str>) -> Result<Option<i32>> {
    let parse = |text| parse_date(text).ok_or_else(|| text::DATE.into());
    text.map(parse).transpose()
}

/// `None` if nothing was given.
fn parse_split(view: &GroupView, fields: &ExpenseFields) -> Result<Option<Split>> {
    let mode = match (fields.split, fields.parts.is_empty()) {
        (None, true) => return Ok(None),
        (None | Some(Mode::Equal), _) => SplitMode::Equal,
        (Some(_), true) => return Err(text::PARTS_MISSING.into()),
        (Some(Mode::Amounts), _) => SplitMode::Amounts,
        (Some(Mode::Percent), _) => SplitMode::Percent,
        (Some(Mode::Shares), _) => SplitMode::Shares,
    };
    if fields.parts.is_empty() {
        let parts = view.members.iter().map(|m| Part::of(&m.key)).collect();
        return Ok(Some(Split { mode, parts }));
    }
    let parts = fields.parts.iter().map(|part| {
        let (who, value) = match part.split_once('=') {
            Some((who, value)) => (who, Some(value)),
            None => (part.as_str(), None),
        };
        let member = person(view, who)?;
        let value = match (mode, value) {
            (SplitMode::Equal, None) => return Ok(Part::of(&member)),
            (SplitMode::Equal, Some(_)) => return Err(text::PART_WITH_VALUE.into()),
            (_, None) => return Err(text::PART_WITHOUT_VALUE.into()),
            (SplitMode::Amounts, Some(value)) => parse_amount(value, &view.currency),
            // Two decimals, like most currencies: 33,33 % are 3333.
            (SplitMode::Percent, Some(value)) => parse_amount(value, "EUR"),
            (SplitMode::Shares, Some(value)) => value.parse().ok(),
        };
        let value = value.ok_or(text::PART_VALUE)?;
        Ok(Part { member, value })
    });
    let parts = parts.collect::<Result<_>>()?;
    Ok(Some(Split { mode, parts }))
}
