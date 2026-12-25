//! Amounts and dates as people write them. Never uses floating point.

use jiff::tz::TimeZone;
use jiff::{Timestamp, Zoned, civil};
use splitp2p_core::crypto::Currency;
use splitp2p_core::input;

/// Smallest units, or `None` for anything unclear like `1.000,00`.
pub fn parse_amount(text: &str, currency: &str) -> Option<u64> {
    input::parse_amount(text, Currency::parse(currency).ok()?)
}

/// `None` if the currency is unknown.
pub fn format_amount(amount: i64, currency: &str) -> Option<String> {
    input::format_amount(amount.into(), Currency::parse(currency).ok()?)
}

/// The current date in the time zone of the device.
pub fn today() -> i32 {
    days(&Zoned::now())
}

/// Date of a time in Unix milliseconds, in the time zone of the device.
pub fn date_of(unix_ms: i64) -> Option<i32> {
    let time = Timestamp::from_millisecond(unix_ms).ok()?;
    Some(days(&time.to_zoned(TimeZone::system())))
}

fn days(time: &Zoned) -> i32 {
    let epoch = civil::date(1970, 1, 1);
    // Days are the largest unit of this difference.
    time.date().since(epoch).map_or(0, |span| span.get_days())
}

/// Days since 1970-01-01 for `YYYY-MM-DD`.
pub fn parse_date(text: &str) -> Option<i32> {
    input::parse_date(text)
}

pub fn format_date(days: i32) -> String {
    input::format_date(days)
}
