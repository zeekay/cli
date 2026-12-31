//! How long a sign-in or a token is asked to last: `--ttl 8h`.
//!
//! IAM's own lifetimes for the client are the ceiling, so asking only shortens.
//! On `hanzo auth login` it is the whole sign-in, renewals included; on
//! `hanzo auth token` it is the one token printed.

use std::str::FromStr;

use anyhow::{bail, Result};

/// A length of time, in whole seconds, at least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ttl(i64);

impl FromStr for Ttl {
    type Err = String;

    /// A whole number and its unit: `90s`, `15m`, `8h` or `7d`.
    fn from_str(text: &str) -> Result<Self, String> {
        let unit = match text.chars().last() {
            Some('s') => 1,
            Some('m') => 60,
            Some('h') => 3_600,
            Some('d') => 86_400,
            _ => return Err("give a number and a unit: 90s, 15m, 8h or 7d".into()),
        };
        text[..text.len() - 1]
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .map(|n| Self(i64::from(n) * unit))
            .ok_or_else(|| format!("{text} is not a length of time: try 90s, 15m, 8h or 7d"))
    }
}

/// The token held or answered lasts longer than was asked for.
#[derive(Debug)]
pub struct Longer;

impl std::fmt::Display for Longer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the token lasts longer than --ttl asked for, so it was not used")
    }
}

impl std::error::Error for Longer {}

impl Ttl {
    /// The token request's `lifetime` field.
    pub(crate) fn seconds(self) -> String {
        self.0.to_string()
    }

    /// Refuse a token that outlives what was asked for at `now` (unix). A minute
    /// is allowed for two clocks that disagree.
    pub(crate) fn holds(self, access_token: &str, now: i64) -> Result<()> {
        if super::store::jwt_exp(access_token).is_none_or(|exp| exp > now + self.0 + 60) {
            bail!(Longer);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn a_number_and_a_unit_is_a_length_of_time() {
        for (text, seconds) in [("90s", 90), ("15m", 900), ("8h", 28_800), ("7d", 604_800)] {
            assert_eq!(text.parse(), Ok(Ttl(seconds)), "{text}");
        }
        for text in [
            "",
            "8",
            "h",
            "0h",
            "-1h",
            "1.5h",
            "8 h",
            "7w",
            "8é",
            "99999999999d",
        ] {
            assert!(text.parse::<Ttl>().is_err(), "{text:?} was read");
        }
    }

    #[test]
    fn a_token_that_outlives_the_request_is_refused() {
        let token = |claims: &str| {
            let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
            format!("h.{body}.s")
        };
        let hour: Ttl = "1h".parse().unwrap();
        assert!(hour.holds(&token(r#"{"exp":4600}"#), 1_000).is_ok());
        assert!(hour.holds(&token(r#"{"exp":4660}"#), 1_000).is_ok());
        assert!(hour
            .holds(&token(r#"{"exp":4661}"#), 1_000)
            .unwrap_err()
            .is::<Longer>());
        assert!(
            hour.holds(&token("{}"), 1_000).is_err(),
            "no end is not a short one"
        );
    }
}
