//! Amounts and dates as people write them. Never uses floating point.

use splitp2p_core::crypto::Currency;
use splitp2p_core::input;

/// Smallest units, or `None` for anything unclear like `1.000,00`.
pub fn parse_amount(text: &str, currency: &str) -> Option<u64> {
    input::parse_amount(text, Currency::parse(currency).ok()?)
}

pub fn format_amount(amount: i64, currency: &str) -> String {
    match Currency::parse(currency) {
        Ok(currency) => input::format_amount(amount.into(), currency),
        Err(_) => amount.to_string(),
    }
}

/// Days since 1970-01-01 for `YYYY-MM-DD`.
pub fn parse_date(text: &str) -> Option<i32> {
    input::parse_date(text)
}

pub fn format_date(days: i32) -> String {
    input::format_date(days)
}
