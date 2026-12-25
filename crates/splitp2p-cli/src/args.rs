//! Command line and its help texts.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Ausgaben teilen, ohne Konto und ohne zentralen Server.
///
/// Gruppen, Personen und Einträge werden über den Anfang ihrer Kennung
/// ausgewählt, nie über den Namen.
#[derive(Parser)]
#[command(name = "splitp2p", version)]
pub struct Cli {
    /// Ordner für Datenbank und Schlüssel, sonst der übliche Ort des Systems
    #[arg(long, global = true, value_name = "ORDNER")]
    pub data_dir: Option<PathBuf>,
    /// Ausgabe als JSON, Beträge in der kleinsten Einheit
    #[arg(long, global = true)]
    pub json: bool,
    /// Mehr Meldungen auf der Standardfehlerausgabe (-v, -vv)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Subcommand)]
pub enum Action {
    /// Profil und Gruppen zeigen
    Status,
    /// Eigenes Profil
    #[command(subcommand)]
    Profile(ProfileAction),
    /// Gruppen
    #[command(subcommand)]
    Group(GroupAction),
    /// Einträge, Mitglieder und Salden einer Gruppe zeigen
    Show { group: String },
    /// Salden und Vorschläge zum Ausgleich zeigen
    Balance { group: String },
    /// Ausgaben
    #[command(subcommand)]
    Expense(ExpenseAction),
    /// Zahlungen zwischen Mitgliedern
    #[command(subcommand)]
    Settlement(SettlementAction),
    /// Kommentare
    #[command(subcommand)]
    Comment(CommentAction),
    /// Eigene Ausgabe, eigene Zahlung oder eigenen Kommentar löschen
    Delete { group: String, record: String },
    /// Dauerhaft laufen und mit anderen Geräten abgleichen
    Serve(ServeArgs),
}

#[derive(Subcommand)]
pub enum ProfileAction {
    /// Profil anlegen, einmal je Ordner
    Create { name: String },
    /// Namen für künftige Gruppen ändern
    Rename {
        name: String,
        /// Auch in dieser Gruppe ändern (mehrfach möglich)
        #[arg(long = "group", value_name = "GRUPPE")]
        groups: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum GroupAction {
    /// Gruppe anlegen
    Create {
        name: String,
        #[arg(long, default_value = "EUR", value_name = "WÄHRUNG")]
        currency: String,
    },
    /// Beitreten; die Einladung wird von der Standardeingabe gelesen
    Join {
        /// Nur speichern und verteilen, ohne Mitglied zu werden
        #[arg(long)]
        observer: bool,
    },
    /// Einladung ausgeben. Wer sie hat, kann alle Ausgaben der Gruppe lesen
    Invite { group: String },
    /// Gruppe auf diesem Gerät umbenennen
    Rename { group: String, name: String },
    /// Gruppe von diesem Gerät entfernen
    Delete {
        group: String,
        /// Löschen bestätigen
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Mode {
    /// Alle gleich
    Equal,
    /// Feste Beträge
    Amounts,
    /// Prozent, zusammen 100
    Percent,
    /// Anteile, etwa 1 und 2
    Shares,
}

#[derive(Args)]
pub struct ExpenseFields {
    /// Wer bezahlt hat, sonst man selbst
    #[arg(long, value_name = "PERSON")]
    pub payer: Option<String>,
    /// JJJJ-MM-TT, sonst heute (UTC)
    #[arg(long, value_name = "DATUM")]
    pub date: Option<String>,
    /// 0 Sonstiges, 1 Essen, 2 Transport, 3 Unterkunft, 4 Aktivitäten,
    /// 5 Einkauf, 6 Gesundheit
    #[arg(long, value_name = "NUMMER")]
    pub category: Option<u8>,
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
    /// Art der Aufteilung
    #[arg(long, value_enum, value_name = "ART")]
    pub split: Option<Mode>,
    /// Beteiligte Person, je nach Aufteilung mit Wert (mehrfach möglich).
    /// Ohne Angabe sind alle beteiligt
    #[arg(long = "for", value_name = "PERSON[=WERT]")]
    pub parts: Vec<String>,
}

#[derive(Subcommand)]
pub enum ExpenseAction {
    /// Ausgabe erfassen
    Add {
        group: String,
        #[arg(long, value_name = "TEXT")]
        title: String,
        #[arg(long, value_name = "BETRAG", allow_hyphen_values = true)]
        amount: String,
        #[command(flatten)]
        fields: ExpenseFields,
    },
    /// Eigene Ausgabe ändern; was fehlt, bleibt
    Edit {
        group: String,
        record: String,
        #[arg(long, value_name = "TEXT")]
        title: Option<String>,
        #[arg(long, value_name = "BETRAG", allow_hyphen_values = true)]
        amount: Option<String>,
        #[command(flatten)]
        fields: ExpenseFields,
    },
}

#[derive(Args)]
pub struct SettlementFields {
    /// Wer gezahlt hat, sonst man selbst
    #[arg(long, value_name = "PERSON")]
    pub from: Option<String>,
    /// JJJJ-MM-TT, sonst heute (UTC)
    #[arg(long, value_name = "DATUM")]
    pub date: Option<String>,
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
}

#[derive(Subcommand)]
pub enum SettlementAction {
    /// Zahlung erfassen
    Add {
        group: String,
        /// Wer das Geld bekommen hat
        #[arg(long, value_name = "PERSON")]
        to: String,
        #[arg(long, value_name = "BETRAG", allow_hyphen_values = true)]
        amount: String,
        #[command(flatten)]
        fields: SettlementFields,
    },
    /// Eigene Zahlung ändern; was fehlt, bleibt
    Edit {
        group: String,
        record: String,
        #[arg(long, value_name = "PERSON")]
        to: Option<String>,
        #[arg(long, value_name = "BETRAG", allow_hyphen_values = true)]
        amount: Option<String>,
        #[command(flatten)]
        fields: SettlementFields,
    },
}

#[derive(Subcommand)]
pub enum CommentAction {
    /// Ausgabe oder Zahlung kommentieren
    Add {
        group: String,
        record: String,
        text: String,
    },
    /// Eigenen Kommentar ändern
    Edit {
        group: String,
        record: String,
        text: String,
    },
}

#[derive(Args)]
pub struct ServeArgs {
    /// Für einen Ordner, der Gruppen nur beobachtet
    #[arg(long)]
    pub observer: bool,
    /// Vollständige Adresse eines Geräts (mehrfach möglich)
    #[arg(long = "peer", value_name = "ADRESSE")]
    pub peers: Vec<String>,
    /// Nicht im lokalen Netz suchen
    #[arg(long)]
    pub no_mdns: bool,
    /// Nur auf diesem Rechner erreichbar sein, für Tests
    #[arg(long, hide = true)]
    pub local_only: bool,
}
