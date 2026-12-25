//! What is written down. Only numbers and fixed words, so that no address,
//! peer id, code or raw error text can end up in a public file.

use std::net::IpAddr;

use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Net {
    Ipv4,
    Ipv6,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Quic,
    Unknown,
}

/// How a connection runs. For a relayed one, network and transport describe
/// the way to the relay as far as this device knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Route {
    pub relayed: bool,
    pub net: Net,
    pub transport: Transport,
}

impl Route {
    pub fn of(address: &Multiaddr) -> Self {
        let mut route = Self {
            relayed: false,
            net: Net::Unknown,
            transport: Transport::Unknown,
        };
        for part in address {
            match part {
                Protocol::Ip4(_) | Protocol::Dns4(_) => route.net = Net::Ipv4,
                Protocol::Ip6(ip) if ip.to_ipv4_mapped().is_some() => route.net = Net::Ipv4,
                Protocol::Ip6(_) | Protocol::Dns6(_) => route.net = Net::Ipv6,
                Protocol::Tcp(_) => route.transport = Transport::Tcp,
                Protocol::QuicV1 | Protocol::Quic => route.transport = Transport::Quic,
                Protocol::P2pCircuit => {
                    route.relayed = true;
                    break;
                }
                _ => {}
            }
        }
        route
    }

    pub fn text(self) -> String {
        let net = match self.net {
            Net::Ipv4 => "IPv4",
            Net::Ipv6 => "IPv6",
            Net::Unknown => "?",
        };
        let transport = match self.transport {
            Transport::Tcp => "TCP",
            Transport::Quic => "QUIC",
            Transport::Unknown => "?",
        };
        let way = if self.relayed { "Relay" } else { "direkt" };
        format!("{way} {net} {transport}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayResult {
    Accepted,
    /// Accepted, but two others were faster.
    NotNeeded,
    Refused,
    Full,
    Unsupported,
    Timeout,
    ConnectionFailed,
    Pending,
    /// Had been accepted and was lost later.
    Lost,
}

#[derive(Debug, Clone, Serialize)]
pub struct Relay {
    /// The last six characters of the peer id of a foreign, public node.
    pub id: String,
    pub net: Net,
    pub transport: Transport,
    pub result: RelayResult,
    pub seconds: f64,
    pub limit_bytes: Option<u64>,
    pub limit_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolePunch {
    /// The first connection was direct already.
    NotNeeded,
    Succeeded,
    Failed,
    /// Relayed, and nothing was reported within the time.
    NoResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Missed,
    NoNetwork,
    NoDht,
    NoRelay,
    NotPublished,
    NotFound,
    NoAddressOfPartner,
    ConnectionFailed,
    WrongCode,
    TransferFailed,
    WrongData,
}

impl Failure {
    pub fn text(self) -> &'static str {
        match self {
            Self::Missed => "Runde verpasst",
            Self::NoNetwork => "Netzwerk nicht startbar",
            Self::NoDht => "keine DHT-Verbindung",
            Self::NoRelay => "kein Relay und nicht von außen erreichbar",
            Self::NotPublished => "eigener Eintrag nicht veröffentlicht",
            Self::NotFound => "anderes Gerät nicht gefunden",
            Self::NoAddressOfPartner => "gefunden, aber ohne Adresse",
            Self::ConnectionFailed => "gefunden, Verbindung gescheitert",
            Self::WrongCode => "Gegenstelle kennt den Code nicht",
            Self::TransferFailed => "verbunden, Übertragung gescheitert",
            Self::WrongData => "Datenprüfung falsch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FoundBy {
    Lookup,
    /// The other device was faster and called.
    Partner,
}

/// All times in seconds since the start of the round.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Round {
    pub round: u32,
    pub dht: Option<f64>,
    pub relay: Option<f64>,
    /// Confirmed from outside without a relay.
    pub reachable_directly: Option<f64>,
    pub published: Option<f64>,
    pub found: Option<f64>,
    pub found_by: Option<FoundBy>,
    /// Earliest find if lookups ran only after 0, 1, 2 and 5 minutes (§7.3).
    pub found_with_spec_schedule: Option<f64>,
    pub connected: Option<f64>,
    pub direct: Option<f64>,
    pub first_route: Option<Route>,
    pub hole_punch: Option<HolePunch>,
    pub transfer_route: Option<Route>,
    pub transfer_ok: bool,
    pub transfer_seconds: Option<f64>,
    pub clock_difference_ms: Option<i64>,
    pub relay_candidates: usize,
    pub relays: Vec<Relay>,
    pub dht_peers: usize,
    pub failed_dials: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub failure: Option<Failure>,
}

impl Round {
    pub fn missing(round: u32, failure: Failure) -> Self {
        Self {
            round,
            failure: Some(failure),
            ..Self::default()
        }
    }
    pub fn found_in_time(&self) -> bool {
        self.found.is_some_and(|t| t <= 120.0)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub format: u32,
    pub network: String,
    pub system: &'static str,
    pub date: String,
    pub planned_rounds: u32,
    pub round_seconds: u64,
    pub ipv6: bool,
    pub found_within_two_minutes: usize,
    pub connected: usize,
    pub connected_directly: usize,
    pub transfers_ok: usize,
    pub rounds: Vec<Round>,
}

impl Report {
    pub fn count(&mut self) {
        let count = |f: fn(&Round) -> bool| self.rounds.iter().filter(|r| f(r)).count();
        self.found_within_two_minutes = count(Round::found_in_time);
        self.connected = count(|r| r.connected.is_some());
        self.connected_directly = count(|r| r.direct.is_some());
        self.transfers_ok = count(|r| r.transfer_ok);
    }

    pub fn table(&self) -> String {
        let time = |t: Option<f64>| t.map_or("–".into(), |t| format!("{t:.0} s"));
        let mut rows = vec![
            [
                "Runde",
                "DHT",
                "Relay",
                "Eintrag",
                "Fund",
                "Takt §7.3",
                "Verbunden",
                "Weg am Ende",
                "DCUtR",
                "2x 50 KB",
                "MB",
                "Grund",
            ]
            .map(String::from),
        ];
        for r in &self.rounds {
            rows.push([
                r.round.to_string(),
                time(r.dht),
                time(r.relay),
                time(r.published),
                time(r.found),
                time(r.found_with_spec_schedule),
                time(r.connected),
                r.transfer_route
                    .or(r.first_route)
                    .map_or("–".into(), Route::text),
                match r.hole_punch {
                    None => "–",
                    Some(HolePunch::NotNeeded) => "unnötig",
                    Some(HolePunch::Succeeded) => "ja",
                    Some(HolePunch::Failed) => "nein",
                    Some(HolePunch::NoResult) => "offen",
                }
                .into(),
                if r.transfer_ok { "ok" } else { "–" }.into(),
                format!("{:.1}", (r.bytes_in + r.bytes_out) as f64 / 1e6),
                r.failure.map_or("", Failure::text).into(),
            ]);
        }
        let mut width = [0; 12];
        for row in &rows {
            for (w, cell) in width.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        let mut out = String::new();
        for (i, row) in rows.iter().enumerate() {
            for (cell, w) in row.iter().zip(width) {
                out.push_str(&format!("| {cell:<w$} "));
            }
            out.push_str("|\n");
            if i == 0 {
                for w in width {
                    out.push_str(&format!("|{}", "-".repeat(w + 2)));
                }
                out.push_str("|\n");
            }
        }
        out.push_str(&format!(
            "\nIn 2 Minuten gefunden: {} von {} (Ziel: 8 von 10). Verbunden: {}, davon direkt: {}. Daten richtig: {}.\n",
            self.found_within_two_minutes,
            self.planned_rounds,
            self.connected,
            self.connected_directly,
            self.transfers_ok,
        ));
        out
    }
}

/// Second line of defence before a file is written: does the text contain an
/// IP address or a full peer id?
pub fn is_revealing(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || ".:".contains(c)))
        .map(|word| word.trim_matches([':', '.']))
        .any(|word| {
            let port_cut = word.rsplit_once(':').map_or(word, |(ip, _)| ip);
            word.parse::<IpAddr>().is_ok()
                || port_cut.parse::<IpAddr>().is_ok()
                || (word.len() > 40 && word.parse::<libp2p::PeerId>().is_ok())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(address: &str) -> Route {
        Route::of(&address.parse().unwrap())
    }

    #[test]
    fn routes() {
        assert_eq!(route("/ip4/203.0.113.5/tcp/1").text(), "direkt IPv4 TCP");
        assert_eq!(
            route("/ip6/2001:db8::1/udp/1/quic-v1").text(),
            "direkt IPv6 QUIC"
        );
        let relay = "/ip4/203.0.113.5/udp/1/quic-v1/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb/p2p-circuit";
        assert_eq!(route(relay).text(), "Relay IPv4 QUIC");
    }

    #[test]
    fn addresses_are_recognised() {
        for bad in [
            "x 203.0.113.5 y",
            "\"203.0.113.5:4001\"",
            "/ip4/203.0.113.5/tcp/1",
            "/ip6/2001:db8::1/tcp/1",
            "[2001:db8::1]:4001",
            "p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
        ] {
            assert!(is_revealing(bad), "{bad}");
        }
    }

    /// The end of a peer id can be a valid, very short peer id by chance.
    #[test]
    fn shortened_ids_are_no_false_alarm() {
        assert!("15ogEh".parse::<libp2p::PeerId>().is_ok());
        assert!(!is_revealing("\"id\": \"15ogEh\""));
    }

    /// A report with every field set contains neither address nor peer id.
    #[test]
    fn reports_reveal_nothing() {
        let way = route("/ip4/203.0.113.5/tcp/4001");
        let mut report = Report {
            format: 1,
            network: "mobilfunk".into(),
            system: "linux",
            date: "2026-12-25".into(),
            planned_rounds: 2,
            round_seconds: 300,
            ipv6: true,
            found_within_two_minutes: 0,
            connected: 0,
            connected_directly: 0,
            transfers_ok: 0,
            rounds: vec![
                Round {
                    round: 1,
                    dht: Some(0.51),
                    relay: Some(12.0),
                    found: Some(119.9),
                    found_by: Some(FoundBy::Lookup),
                    connected: Some(130.0),
                    first_route: Some(way),
                    transfer_route: Some(way),
                    transfer_ok: true,
                    clock_difference_ms: Some(-12),
                    relays: vec![Relay {
                        id: "nj75Nb".into(),
                        net: Net::Ipv4,
                        transport: Transport::Tcp,
                        result: RelayResult::Accepted,
                        seconds: 12.0,
                        limit_bytes: Some(131_072),
                        limit_seconds: Some(120),
                    }],
                    ..Round::default()
                },
                Round::missing(2, Failure::NotFound),
            ],
        };
        report.count();
        assert_eq!((report.found_within_two_minutes, report.connected), (1, 1));
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(!is_revealing(&json) && !is_revealing(&report.table()));
        assert!(!json.contains("203") && report.table().contains("nicht gefunden"));
    }
}
