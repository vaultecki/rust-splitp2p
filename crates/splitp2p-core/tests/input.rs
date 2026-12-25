//! Amounts and dates as entered by people (section 8.3).
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use splitp2p_core::crypto::Currency;
use splitp2p_core::input::{format_amount, format_date, parse_amount, parse_date};

fn currency(code: &str) -> Currency {
    Currency::parse(code).unwrap()
}

#[test]
fn amounts() {
    let eur = |text| parse_amount(text, currency("EUR"));
    for (text, amount) in [
        ("10", 1000),
        ("10,00", 1000),
        ("10.5", 1050),
        (" 0,01 ", 1),
        ("007", 700),
        ("10000000000", 1_000_000_000_000),
    ] {
        assert_eq!(eur(text), Some(amount), "{text}");
    }
    for text in [
        "",
        "0",
        "0,00",
        "-1",
        "+1",
        "1e3",
        "1.000,00",
        "1,000.00",
        "1 000",
        "1,234",
        ",5",
        "5,",
        ".",
        "١",
        "10000000000,01",
        "99999999999999999999999",
        "1,2,3",
        "NaN",
    ] {
        assert_eq!(eur(text), None, "{text}");
    }
    let jpy = |text| parse_amount(text, currency("JPY"));
    assert_eq!(jpy("1000"), Some(1000));
    assert_eq!(jpy("10,0"), None);
}

#[test]
fn formatting() {
    let eur = currency("EUR");
    for (amount, text) in [
        (0, "0,00"),
        (5, "0,05"),
        (-5, "-0,05"),
        (123_456, "1234,56"),
        (-100, "-1,00"),
    ] {
        assert_eq!(format_amount(amount, eur), text);
    }
    assert_eq!(format_amount(-1234, currency("KRW")), "-1234");
}

#[test]
fn dates() {
    for (text, days) in [
        ("1970-01-01", 0),
        ("2000-02-29", 11016),
        ("2026-12-24", 20811),
        ("9999-12-31", 2_932_896),
    ] {
        assert_eq!(parse_date(text), Some(days), "{text}");
        assert_eq!(format_date(days), text);
    }
    for text in [
        "",
        "1969-12-31",
        "2026-02-29",
        "2100-02-29",
        "2026-13-01",
        "2026-00-01",
        "2026-01-00",
        "2026-04-31",
        "2026-1-1",
        "26-01-01",
        "10000-01-01",
        "2026/01/01",
        "+026-01-01",
        "2026-01-01 ",
    ] {
        assert_eq!(parse_date(text), None, "{text}");
    }
}

proptest! {
    #[test]
    fn round_trips(amount in 1..=1_000_000_000_000u64, days in 0..=2_932_896i32) {
        for code in ["EUR", "JPY"] {
            let text = format_amount(i128::from(amount), currency(code));
            if let Some(read) = parse_amount(&text, currency(code)) {
                prop_assert_eq!(read, amount);
            } else {
                prop_assert!(false, "{}", text);
            }
        }
        prop_assert_eq!(parse_date(&format_date(days)), Some(days));
    }

    #[test]
    fn any_text(text in ".*") {
        let _ = parse_amount(&text, currency("EUR"));
        let _ = parse_date(&text);
    }
}
