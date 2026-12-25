//! Amounts and dates as people write them (section 8.3). Never `f64`.

use crate::crypto::Currency;
use crate::validate::{AMOUNTS, DATES};

/// Digits after the decimal point.
pub fn decimals(currency: Currency) -> usize {
    match currency.as_str() {
        "JPY" | "KRW" | "ISK" | "VND" | "CLP" => 0,
        _ => 2,
    }
}

/// Text to the smallest unit. Comma and point are decimal separators;
/// thousands separators, signs and surplus digits are refused.
pub fn parse_amount(text: &str, currency: Currency) -> Option<u64> {
    let decimals = decimals(currency);
    let text = text.trim();
    let (whole, fraction) = match text.split_once([',', '.']) {
        Some((whole, fraction)) if !fraction.is_empty() => (whole, fraction),
        Some(_) => return None,
        None => (text, ""),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) || fraction.len() > decimals {
        return None;
    }
    let amount: u64 = format!("{whole}{fraction:0<decimals$}").parse().ok()?;
    AMOUNTS.contains(&amount).then_some(amount)
}

/// Smallest unit to text with a decimal comma and without a currency.
pub fn format_amount(amount: i128, currency: Currency) -> String {
    let decimals = decimals(currency);
    let sign = if amount < 0 { "-" } else { "" };
    let digits = format!("{:0>1$}", amount.unsigned_abs(), decimals + 1);
    let (whole, fraction) = digits.split_at(digits.len() - decimals);
    let separator = if decimals > 0 { "," } else { "" };
    format!("{sign}{whole}{separator}{fraction}")
}

/// `YYYY-MM-DD` to days since 1970-01-01.
pub fn parse_date(text: &str) -> Option<i32> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| {
        let part = text.get(range)?;
        let valid = part.bytes().all(|b| b.is_ascii_digit());
        valid.then(|| part.parse::<i32>().ok())?
    };
    let days = days_from_civil(number(0..4)?, number(5..7)?, number(8..10)?);
    // Impossible dates such as February 30th do not come back unchanged.
    (DATES.contains(&days) && format_date(days) == text).then_some(days)
}

/// Days since 1970-01-01 to `YYYY-MM-DD`.
pub fn format_date(days: i32) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

// Both functions count years from March, so the leap day comes last. An era
// is 400 years or 146,097 days. 719,468 days lie between 0000-03-01 and 1970.

fn days_from_civil(year: i32, month: i32, day: i32) -> i32 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i32) -> (i32, i32, i32) {
    let days = i64::from(days) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year as i32, month as i32, day as i32)
}
