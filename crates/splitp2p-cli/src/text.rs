//! All messages, in German.

use splitp2p_engine::input::{date_of, format_date};
use splitp2p_engine::{Error, Event};

pub const JOIN_PROMPT: &str = "Einladung einfügen und mit der Eingabetaste bestätigen:";
pub const INVITE_AS_ARGUMENT: &str = "Eine Einladung darf nicht als Argument angegeben werden, \
     sonst steht das Geheimnis der Gruppe in der Prozessliste und im Verlauf der Shell. \
     Lösche sie dort und gib sie über die Standardeingabe an.";
pub const INVITE_WARNING: &str = "Wer diesen Code hat, kann alle Ausgaben der Gruppe lesen.";
pub const CONFIRM_DELETE: &str = "Die Gruppe wird mit allen Einträgen von diesem Gerät entfernt. \
     Die anderen erfahren davon nichts, für sie bleibst du Mitglied. \
     Zum Löschen --yes anfügen.";
pub const SERVE_AS_OBSERVER: &str =
    "Dieser Ordner beobachtet Gruppen nur. Starte ihn mit „serve --observer“.";
pub const FULL: &str = "nicht mehr alle Einträge passen in diese Gruppe, der Abgleich ist \
     unvollständig";
pub const AMOUNT: &str =
    "Der Betrag ist ungültig. Beispiele: 12, 12,50 oder 12.50, ohne Tausendertrenner.";
pub const DATE: &str = "Das Datum ist ungültig. Es muss die Form JJJJ-MM-TT haben.";
pub const PART_WITHOUT_VALUE: &str =
    "Bei dieser Aufteilung braucht jede Person einen Wert, etwa --for 1a2b3c4d=2.";
pub const PART_WITH_VALUE: &str =
    "Bei gleicher Aufteilung haben die Personen keinen Wert. Meintest du --split shares?";
pub const PART_VALUE: &str = "Der Wert hinter --for ist ungültig.";
pub const PARTS_MISSING: &str =
    "Für diese Aufteilung müssen die Beteiligten mit --for angegeben werden.";
pub const NOT_AN_EXPENSE: &str = "Der Eintrag ist keine Ausgabe.";
pub const NOT_A_SETTLEMENT: &str = "Der Eintrag ist keine Zahlung.";
pub const NO_DATA_DIR: &str = "Es gibt keinen Standardordner für Daten. Gib ihn mit --data-dir an.";
pub const STDIN: &str = "Die Einladung konnte nicht gelesen werden.";
pub const READ_ONLY: &str = "Hinweis: Dieser Ordner lässt sich nur lesen. Die Datei identity.key \
     fehlt oder gehört nicht zum Profil.";

pub fn unknown_prefix(what: &str, text: &str) -> String {
    format!(
        "{what} „{text}“ gibt es nicht. Gib den Anfang der Kennung an, nicht den Namen. \
         „splitp2p status“ und „splitp2p show“ zeigen sie."
    )
}

pub fn ambiguous_prefix(what: &str, text: &str) -> String {
    format!("{what} „{text}“ ist nicht eindeutig. Gib mehr Zeichen der Kennung an.")
}

/// Names the problem and what to do about it.
pub fn error(error: &Error) -> String {
    let text = match error {
        Error::NoProfile => {
            "Es gibt noch kein Profil. Lege es mit „splitp2p profile create NAME“ an."
        }
        Error::ProfileExists => "In diesem Ordner gibt es schon ein Profil.",
        Error::ObserverFolder => {
            "Dieser Ordner gehört einem Beobachter und kann kein Profil haben. \
             Nimm mit --data-dir einen anderen Ordner."
        }
        Error::MemberFolder => {
            "Dieser Ordner gehört einem Mitglied und kann keine Gruppen beobachten. \
             Nimm mit --data-dir einen anderen Ordner."
        }
        Error::ReadOnly => {
            "Die Datei identity.key fehlt oder gehört nicht zum Profil. Ohne sie lässt sich \
             nichts ändern. Stelle sie aus einer Sicherung wieder her."
        }
        Error::BadKeyFile => {
            "Eine Schlüsseldatei ist beschädigt. Stelle sie aus einer Sicherung wieder her."
        }
        Error::AlreadyRunning => "Für diesen Ordner läuft bereits ein „serve“. Beende es zuerst.",
        Error::NoNetwork | Error::Internal => {
            "Interner Fehler. Mehr Einzelheiten zeigt der Aufruf mit -vv."
        }
        Error::InvalidId => "Eine Kennung ist ungültig.",
        Error::UnknownGroup => "Diese Gruppe gibt es nicht.",
        Error::UnknownRecord => "Diesen Eintrag gibt es nicht.",
        Error::NotAuthor => {
            "Nur wer den Eintrag erfasst hat, kann ihn ändern oder löschen. \
             Du kannst ihn kommentieren."
        }
        Error::Deleted => "Der Eintrag ist gelöscht.",
        Error::WrongKind => "Der Eintrag hat eine andere Art.",
        Error::GroupFull => "Die Gruppe ist voll, sie nimmt keine neuen Einträge mehr auf.",
        Error::InvalidName => "Der Name ist leer, zu lang oder enthält Steuerzeichen.",
        Error::InvalidCurrency => {
            "Diese Währung gibt es nicht. Nimm einen Code nach ISO 4217, etwa EUR oder CHF."
        }
        Error::UnknownCurrency => {
            "Diese Version kennt die Währung der Gruppe nicht. Bitte aktualisiere das Programm \
             und tritt dann erneut bei."
        }
        Error::InvalidInvite => {
            "Die Einladung ist ungültig oder unvollständig. Kopiere sie noch einmal ganz."
        }
        Error::InvalidAddress => {
            "Die Adresse ist ungültig. Beispiel: /ip4/192.168.1.2/udp/4001/quic-v1/p2p/12D3…"
        }
        Error::AddressWithoutPeer => {
            "In der Adresse fehlt am Ende /p2p/ mit der Kennung des Geräts. \
             „serve“ zeigt sie dort vollständig an."
        }
        Error::InvalidField(field) => return invalid_field(field),
        Error::PeopleCount => "An einer Ausgabe müssen 1 bis 100 Personen beteiligt sein.",
        Error::DuplicatePerson => "Eine Person ist doppelt angegeben.",
        Error::AmountSum => {
            "Die einzelnen Beträge ergeben nicht den Gesamtbetrag. Gib sie mit --for neu an."
        }
        Error::PercentSum => "Die Prozente ergeben nicht 100.",
        Error::ShareSum => "Mindestens ein Anteil muss größer als 0 sein.",
        Error::TooNew => {
            "Die Datenbank stammt von einer neueren Version. Bitte aktualisiere das Programm."
        }
        Error::ForeignDatabase => "Die Datei splitp2p.db ist keine Datenbank dieses Programms.",
        Error::Storage(details) => {
            return format!("Der Ordner lässt sich nicht lesen oder beschreiben: {details}");
        }
        Error::Network(details) => {
            return format!("Das Netzwerk lässt sich nicht starten: {details}");
        }
    };
    text.to_owned()
}

fn invalid_field(field: &str) -> String {
    let text = match field {
        "Amount" => "Der Betrag ist zu groß oder 0.",
        "Name" => "Der Name muss 1 bis 40 Zeichen haben.",
        "Title" => "Der Titel muss 1 bis 120 Zeichen haben, ohne Zeilenumbruch.",
        "Note" => "Die Notiz darf höchstens 2.000 Zeichen haben.",
        "Text" => "Der Kommentar muss 1 bis 2.000 Zeichen haben.",
        "Date" => "Das Datum muss zwischen 1970 und 9999 liegen.",
        "SplitInput" => "Ein Anteil ist zu groß.",
        "Parties" => "Zahler und Empfänger müssen verschieden sein.",
        _ => return format!("Eine Angabe ist ungültig ({field})."),
    };
    text.to_owned()
}

pub fn category(category: u8) -> &'static str {
    match category {
        1 => "Essen und Trinken",
        2 => "Transport",
        3 => "Unterkunft",
        4 => "Aktivitäten",
        5 => "Einkauf",
        6 => "Gesundheit",
        _ => "Sonstiges",
    }
}

/// `24.12.2026`
pub fn date(days: i32) -> String {
    let iso = format_date(days);
    let mut parts = iso.rsplitn(3, '-');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(day), Some(month), Some(year)) => format!("{day}.{month}.{year}"),
        _ => iso,
    }
}

/// Date of a time in Unix milliseconds.
pub fn day(unix_ms: i64) -> String {
    date_of(unix_ms).map_or_else(|| "?".into(), date)
}

/// One line for `serve`, or `None` if it is not worth one.
pub fn event(event: &Event) -> Option<String> {
    let short = |id: &str| id.get(..8).unwrap_or(id).to_owned();
    Some(match event {
        Event::Listening { address } => format!("Erreichbar unter {address}"),
        Event::GroupChanged { group } => format!("Gruppe {}: geändert", short(group)),
        Event::Synced { group } => format!("Gruppe {}: abgeglichen", short(group)),
        Event::PeersChanged { group } => {
            format!("Gruppe {}: Geräte verbunden oder getrennt", short(group))
        }
        Event::GroupFull { group } => format!("Gruppe {}: {FULL}", short(group)),
        Event::OwnReplaced { group, record } => format!(
            "Gruppe {}: Dein Eintrag {} wurde durch eine neuere Fassung ersetzt",
            short(group),
            short(&record.id)
        ),
        Event::Reloaded | Event::Finished { .. } => return None,
    })
}
