//! Amounts and dates as entered by people (section 8.3).
#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use splitp2p_core::crypto::Currency;
use splitp2p_core::input::{decimals, format_amount, format_date, parse_amount, parse_date};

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
        assert_eq!(format_amount(amount, eur).unwrap(), text);
    }
    assert_eq!(format_amount(-1234, currency("KRW")).unwrap(), "-1234");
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
            let text = format_amount(i128::from(amount), currency(code)).unwrap();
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

/// Changing any of these would change the value of stored amounts.
#[test]
fn decimals_never_change() {
    for (digits, codes) in [
        (
            0,
            "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF",
        ),
        (3, "BHD IQD JOD KWD LYD OMR TND"),
        (4, "CLF UYW"),
        (
            2,
            "EUR USD GBP CHF CZK DKK HUF NOK PLN RON SEK TRY AED COU ZWG BOV",
        ),
    ] {
        for code in codes.split(' ') {
            assert_eq!(decimals(currency(code)), Some(digits), "{code}");
        }
    }
    let letters = b'A'..=b'Z';
    let mut count = [0; 5];
    for a in letters.clone() {
        for b in letters.clone() {
            for c in letters.clone() {
                let code = String::from_utf8(vec![a, b, c]).unwrap();
                if let Some(digits) = decimals(currency(&code)) {
                    count[digits] += 1;
                }
            }
        }
    }
    assert_eq!(count, [17, 0, 139, 7, 2]);
}

#[test]
fn three_four_and_unknown() {
    let (kwd, clf) = (currency("KWD"), currency("CLF"));
    assert_eq!(parse_amount("1,5", kwd), Some(1_500));
    assert_eq!(parse_amount("1,2345", kwd), None);
    assert_eq!(format_amount(1_005, kwd).unwrap(), "1,005");
    assert_eq!(parse_amount("1.2345", clf), Some(12_345));
    assert_eq!(format_amount(-5, clf).unwrap(), "-0,0005");
    for code in ["ZZZ", "XAU", "XXX"] {
        assert_eq!(decimals(currency(code)), None);
        assert_eq!(parse_amount("1", currency(code)), None);
        assert_eq!(format_amount(1, currency(code)), None);
    }
}
