//! Throwaway prototype for milestone 5: do two devices in different networks
//! find each other as described in section 7.3 of the specification?

mod node;
mod report;
mod wire;

use std::error::Error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::{ToSpan, Zoned, civil::Time};
use libp2p::PeerId;
use sha2::{Digest, Sha256};

use crate::node::RoundKey;
use crate::report::{Failure, Report, Round, is_revealing};

const HELP: &str = "\
m5 code
    Gibt einen neuen zufälligen Code aus.

m5 check
    Prüft dieses Gerät allein (2 Minuten): DHT, Relay, eigener Eintrag.

m5 run --code CODE --start HH:MM --network heimnetz|mobilfunk|anderes
    Die Messung. Auf beiden Geräten mit demselben Code und derselben Uhrzeit
    starten, mindestens eine Minute vorher.

    --rounds N       Anzahl der Runden, sonst 10
    --seconds N      Länge einer Runde, sonst 300 (auf beiden Geräten gleich)
    --out DATEI      Ergebnis, sonst m5-<network>.json
";

pub fn unix_ms() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

struct Options {
    code: String,
    start: i64,
    network: String,
    rounds: u32,
    seconds: u64,
    file: String,
}

/// The next time the clock shows `text`. A start missed by less than an hour
/// counts, so that a device can join late.
fn start_time(text: &str, now: &Zoned) -> Result<i64, Box<dyn Error>> {
    let time: Time = text.parse()?;
    let today = now.with().time(time).build()?;
    let start = if today.timestamp() < (now - 1.hour()).timestamp() {
        today.checked_add(1.day())?
    } else {
        today
    };
    Ok(start.timestamp().as_second())
}

fn options(mut args: impl Iterator<Item = String>) -> Result<Options, Box<dyn Error>> {
    let (mut code, mut start, mut network, mut file) = (None, None, None, None);
    let (mut rounds, mut seconds) = (10, 300);
    while let Some(name) = args.next() {
        let value = args.next().ok_or(format!("{name}: Wert fehlt"))?;
        match name.as_str() {
            "--code" => code = Some(value),
            "--start" => start = Some(start_time(&value, &Zoned::now())?),
            "--network" => network = Some(value),
            "--rounds" => rounds = value.parse()?,
            "--seconds" => seconds = value.parse()?,
            "--out" => file = Some(value),
            _ => return Err(format!("unbekannt: {name}").into()),
        }
    }
    let network = network.ok_or("--network fehlt")?;
    if !["heimnetz", "mobilfunk", "anderes"].contains(&network.as_str()) {
        return Err("--network: heimnetz, mobilfunk oder anderes".into());
    }
    let code = code.ok_or("--code fehlt")?;
    if code.len() < 16 {
        return Err("--code ist zu kurz, bitte mit `m5 code` erzeugen".into());
    }
    if rounds == 0 || seconds < 60 {
        return Err("mindestens eine Runde und 60 Sekunden".into());
    }
    Ok(Options {
        code,
        start: start.ok_or("--start fehlt")?,
        rounds,
        seconds,
        file: file.unwrap_or(format!("m5-{network}.json")),
        network,
    })
}

fn new_code() -> String {
    let digest = Sha256::digest(PeerId::random().to_bytes());
    digest[..10].iter().map(|b| format!("{b:02x}")).collect()
}

async fn wait_until(unix: i64) {
    // In small steps: a suspended or corrected clock is noticed.
    loop {
        let left = unix * 1000 - unix_ms();
        if left <= 0 {
            return;
        }
        let step = Duration::from_millis(left.min(1000).unsigned_abs());
        tokio::time::sleep(step).await;
    }
}

fn save(report: &Report, file: &str) -> Result<(), Box<dyn Error>> {
    let json = serde_json::to_string_pretty(report)?;
    if is_revealing(&json) {
        return Err("Das Ergebnis enthält eine Adresse und wird nicht gespeichert.".into());
    }
    std::fs::write(file, json + "\n")?;
    Ok(())
}

async fn measure(o: Options) -> Result<(), Box<dyn Error>> {
    let mut report = Report {
        format: 1,
        network: o.network,
        system: std::env::consts::OS,
        date: Zoned::now().strftime("%Y-%m-%d").to_string(),
        planned_rounds: o.rounds,
        round_seconds: o.seconds,
        ipv6: node::has_ipv6(),
        found_within_two_minutes: 0,
        connected: 0,
        connected_directly: 0,
        transfers_ok: 0,
        rounds: Vec::new(),
    };
    save(&report, &o.file)?;
    let at = jiff::Timestamp::from_second(o.start)?.to_zoned(jiff::tz::TimeZone::system());
    eprintln!(
        "Start um {}, {} Runden zu {} s. Bitte Gerät nicht schlafen lassen.",
        at.strftime("%d.%m.%Y %H:%M:%S"),
        o.rounds,
        o.seconds
    );
    for round in 1..=o.rounds {
        let start = o.start + i64::from(round - 1) * o.seconds as i64;
        // Late by more than a few seconds would distort the times.
        let result = if unix_ms() > start * 1000 + 5_000 {
            eprintln!("  Runde {round:>2}  verpasst");
            Round::missing(round, Failure::Missed)
        } else {
            wait_until(start).await;
            let length = Duration::from_secs(o.seconds - 10);
            node::run(round, RoundKey::new(&o.code, start), length).await
        };
        if let Some(failure) = result.failure {
            eprintln!("  Runde {round:>2}  Ergebnis: {}", failure.text());
        }
        report.rounds.push(result);
        report.count();
        // The series must go on; the table still follows at the end.
        if let Err(error) = save(&report, &o.file) {
            eprintln!("Nicht gespeichert: {error}");
        }
    }
    println!("\n{}\nGespeichert: {}", report.table(), o.file);
    Ok(())
}

async fn check() {
    eprintln!("Prüfe zwei Minuten lang ohne Gegenstelle.");
    let r = node::run(1, RoundKey::new(&new_code(), 0), Duration::from_secs(120)).await;
    let line = |name: &str, time: Option<f64>| {
        let text = time.map_or("NEIN".into(), |t| format!("ja, nach {t:.0} s"));
        println!("{name:<34}{text}");
    };
    println!(
        "{:<34}{}",
        "IPv6",
        if node::has_ipv6() { "ja" } else { "nein" }
    );
    line("DHT erreicht", r.dht);
    line("Relay reserviert", r.relay);
    line("Ohne Relay von außen erreichbar", r.reachable_directly);
    line("Eigener Eintrag veröffentlicht", r.published);
    println!("{:<34}{}", "Mögliche Relays gesehen", r.relay_candidates);
    println!(
        "{:<34}{:.1} MB",
        "Datenmenge",
        (r.bytes_in + r.bytes_out) as f64 / 1e6
    );
    for relay in &r.relays {
        println!(
            "  Relay …{}  {:?}  {:.1} s",
            relay.id, relay.result, relay.seconds
        );
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Silent unless RUST_LOG is set. That output does contain addresses.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("code") => {
            println!("{}", new_code());
            Ok(())
        }
        Some("check") => {
            check().await;
            Ok(())
        }
        Some("run") => match options(args) {
            Ok(options) => measure(options).await,
            Err(error) => Err(error),
        },
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_is_the_next_matching_time() {
        let now: Zoned = "2026-12-25T20:30:30[Europe/Berlin]".parse().unwrap();
        let start = |text| {
            let start = start_time(text, &now).unwrap();
            start - now.timestamp().as_second()
        };
        assert_eq!(start("20:35"), 270);
        assert_eq!(start("20:30"), -30);
        assert_eq!(start("08:00"), 11 * 3600 + 29 * 60 + 30);
        assert!(start_time("25:00", &now).is_err());
    }

    #[test]
    fn codes_differ() {
        assert_eq!(new_code().len(), 20);
        assert_ne!(new_code(), new_code());
    }
}
