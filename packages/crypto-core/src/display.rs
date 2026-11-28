//! Deterministic intent presentation.
//!
//! The text a user approves is derived from the canonical, signed intent fields
//! (`intent_type`, `amount`, `party`) by one deterministic function. A challenge whose
//! `display` differs from that derivation is invalid, so an unsigned or partner-chosen
//! string can never contradict the signed amount, currency or recipient.
//!
//! This is a presentation rule, not a cryptographic primitive. The derivation is pinned by
//! test vectors so every client (Rust, Kotlin via UniFFI, future SDKs) renders identically.

use crate::error::{Error, Result};
use crate::intent::{DisplayText, Intent, IntentType, Money};

/// Intent types accepted for issuance in the bounded demonstration.
pub const ALLOWED_INTENT_TYPES: &[&str] = &["payment", "atm_withdrawal", "card_unlock", "step_up"];

/// Maximum amount in minor units (inclusive). Bounds the demonstration to sane values.
pub const MAX_AMOUNT_MINOR_UNITS: i64 = 1_000_000_000_000;

/// Maximum counterparty length in Unicode scalar values.
pub const MAX_PARTY_CHARS: usize = 64;

/// (ISO 4217 code, symbol, minor-unit exponent) accepted by the demonstration.
const CURRENCIES: &[(&str, &str, u32)] = &[
    ("USD", "$", 2),
    ("EUR", "€", 2),
    ("GBP", "£", 2),
    ("JPY", "¥", 0),
];

fn currency(code: &str) -> Result<(&'static str, u32)> {
    CURRENCIES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, sym, exp)| (*sym, *exp))
        .ok_or(Error::InvalidIntent("unsupported currency"))
}

fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format money as symbol + grouped major units + minor units, e.g. `$1,234.56`, `¥5,000`.
pub fn format_money(m: &Money) -> Result<String> {
    if m.value_minor_units <= 0 || m.value_minor_units > MAX_AMOUNT_MINOR_UNITS {
        return Err(Error::InvalidIntent("amount out of range"));
    }
    let (sym, exp) = currency(&m.currency)?;
    let v = m.value_minor_units as u64;
    if exp == 0 {
        return Ok(format!("{sym}{}", group_thousands(v)));
    }
    let div = 10u64.pow(exp);
    Ok(format!(
        "{sym}{}.{:0width$}",
        group_thousands(v / div),
        v % div,
        width = exp as usize
    ))
}

/// Allowed counterparty characters (allowlist, review party allowlist. ASCII letters and digits, a
/// single space, a few punctuation marks, and letters from Latin-1 Supplement and Latin
/// Extended-A. Everything else is rejected: control, format, bidirectional, zero-width,
/// combining, private-use, unassigned and non-Latin-script characters, and visible blanks
/// such as U+2800. This deliberately keeps the demonstration's approved text unambiguous
/// at the cost of rejecting legitimate non-Latin names.
fn is_allowed_party_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, ' ' | '&' | '\'' | '-' | '.' | ',' | '(' | ')' | '/')
        || (('\u{00C0}'..='\u{017F}').contains(&c) && c != '\u{00D7}' && c != '\u{00F7}')
}

fn check_party(p: &str) -> Result<()> {
    let n = p.chars().count();
    if n == 0 || n > MAX_PARTY_CHARS {
        return Err(Error::InvalidIntent("party length out of range"));
    }
    if p.trim() != p || p.contains("  ") {
        return Err(Error::InvalidIntent(
            "party has surrounding or repeated spaces",
        ));
    }
    if !p.chars().all(is_allowed_party_char) {
        return Err(Error::InvalidIntent(
            "party contains a character outside the allowed set",
        ));
    }
    // Review party ambiguity: the party must not be able to imitate the amount or the "at"
    // separator of the derived text ("$10.00 at Bob at Evil Corp", "at $9,999.00 refund").
    if p.split(' ').any(|w| w.eq_ignore_ascii_case("at")) {
        return Err(Error::InvalidIntent("party contains the separator word at"));
    }
    let b = p.as_bytes();
    if b.windows(3)
        .any(|w| w[0].is_ascii_digit() && (w[1] == b'.' || w[1] == b',') && w[2].is_ascii_digit())
    {
        return Err(Error::InvalidIntent("party contains an amount-like number"));
    }
    Ok(())
}

/// Validate the structured intent fields and derive the exact display text.
pub fn derive_display(
    intent_type: &IntentType,
    amount: Option<&Money>,
    party: Option<&str>,
) -> Result<DisplayText> {
    let party = party.ok_or(Error::InvalidIntent("party required"))?;
    check_party(party)?;
    let (title, body) = match intent_type.as_str() {
        "payment" => {
            let m = amount.ok_or(Error::InvalidIntent("amount required"))?;
            (
                "Approve payment",
                format!("{} at {party}", format_money(m)?),
            )
        }
        "atm_withdrawal" => {
            let m = amount.ok_or(Error::InvalidIntent("amount required"))?;
            (
                "Approve ATM withdrawal",
                format!("{} at {party}", format_money(m)?),
            )
        }
        "card_unlock" => {
            if amount.is_some() {
                return Err(Error::InvalidIntent("amount not allowed"));
            }
            (
                "Approve card unlock",
                format!("Unlock card for use at {party}"),
            )
        }
        "step_up" => {
            if amount.is_some() {
                return Err(Error::InvalidIntent("amount not allowed"));
            }
            (
                "Confirm it is you",
                format!("Sign-in confirmation for {party}"),
            )
        }
        _ => return Err(Error::InvalidIntent("unsupported intent type")),
    };
    Ok(DisplayText {
        title: title.to_string(),
        body,
    })
}

impl Intent {
    /// Build a validated intent whose display is derived from the signed fields.
    /// `scope_extra` is not accepted for issuance in the demonstration profile.
    pub fn derived(
        intent_type: IntentType,
        amount: Option<Money>,
        party: Option<String>,
    ) -> Result<Self> {
        let display = derive_display(&intent_type, amount.as_ref(), party.as_deref())?;
        Ok(Intent {
            intent_type,
            amount,
            party,
            scope_extra: None,
            display,
        })
    }

    /// True when the carried display text equals the deterministic derivation.
    pub fn check_display(&self) -> Result<()> {
        if self.scope_extra.is_some() {
            return Err(Error::InvalidIntent("scope_extra not accepted"));
        }
        let want = derive_display(
            &self.intent_type,
            self.amount.as_ref(),
            self.party.as_deref(),
        )?;
        if want != self.display {
            return Err(Error::InvalidIntent("display does not match signed fields"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usd(v: i64) -> Money {
        Money {
            currency: "USD".into(),
            value_minor_units: v,
        }
    }

    #[test]
    fn display_vectors() {
        let cases: &[(&str, Option<Money>, &str, &str, &str)] = &[
            (
                "payment",
                Some(usd(2500)),
                "Acme Coffee",
                "Approve payment",
                "$25.00 at Acme Coffee",
            ),
            (
                "payment",
                Some(usd(123_456_789)),
                "Globex",
                "Approve payment",
                "$1,234,567.89 at Globex",
            ),
            (
                "payment",
                Some(usd(5)),
                "Corner Shop",
                "Approve payment",
                "$0.05 at Corner Shop",
            ),
            (
                "atm_withdrawal",
                Some(Money {
                    currency: "EUR".into(),
                    value_minor_units: 10_000,
                }),
                "Bank ATM 12",
                "Approve ATM withdrawal",
                "€100.00 at Bank ATM 12",
            ),
            (
                "payment",
                Some(Money {
                    currency: "JPY".into(),
                    value_minor_units: 5000,
                }),
                "Kiosk",
                "Approve payment",
                "¥5,000 at Kiosk",
            ),
            (
                "payment",
                Some(Money {
                    currency: "GBP".into(),
                    value_minor_units: 999,
                }),
                "Café Ü",
                "Approve payment",
                "£9.99 at Café Ü",
            ),
            (
                "card_unlock",
                None,
                "Acme Bank",
                "Approve card unlock",
                "Unlock card for use at Acme Bank",
            ),
            (
                "step_up",
                None,
                "Acme Bank",
                "Confirm it is you",
                "Sign-in confirmation for Acme Bank",
            ),
        ];
        for (t, m, p, title, body) in cases {
            let d = derive_display(&IntentType(t.to_string()), m.as_ref(), Some(p)).unwrap();
            assert_eq!((d.title.as_str(), d.body.as_str()), (*title, *body));
        }
    }

    #[test]
    fn rejects_invalid_fields() {
        let bad: Vec<(&str, Option<Money>, Option<&str>)> = vec![
            ("anything-goes", Some(usd(1)), Some("X")),
            ("payment", Some(usd(0)), Some("X")),
            ("payment", Some(usd(-5)), Some("X")),
            ("payment", Some(usd(MAX_AMOUNT_MINOR_UNITS + 1)), Some("X")),
            (
                "payment",
                Some(Money {
                    currency: "ZZZ".into(),
                    value_minor_units: 1,
                }),
                Some("X"),
            ),
            ("payment", None, Some("X")),
            ("payment", Some(usd(1)), None),
            ("payment", Some(usd(1)), Some("")),
            ("payment", Some(usd(1)), Some(" padded")),
            ("payment", Some(usd(1)), Some("line\nbreak")),
            ("card_unlock", Some(usd(1)), Some("X")),
        ];
        for (t, m, p) in bad {
            assert!(
                derive_display(&IntentType(t.to_string()), m.as_ref(), p).is_err(),
                "{t} {m:?} {p:?}"
            );
        }
        for tricky in [
            "Acme\u{202E}eeffoC",         // right-to-left override
            "Acme\u{2066}Coffee\u{2069}", // isolate controls
            "Acme\u{200B}Coffee",         // zero-width space
            "Acme\u{200D}Coffee",         // zero-width joiner
            "Acme\u{FEFF}Coffee",         // byte order mark
            "Acme\u{00AD}Coffee",         // soft hyphen
            "Acme\u{00A0}Coffee",         // no-break space
            "Acme\u{3000}Coffee",         // ideographic space
            "Acme  Coffee",               // double space
            "Acme\u{E0041}Coffee",        // tag character
        ] {
            assert!(
                derive_display(&IntentType::payment(), Some(&usd(1)), Some(tricky)).is_err(),
                "{tricky:?}"
            );
        }
        let long = "x".repeat(MAX_PARTY_CHARS + 1);
        assert!(derive_display(&IntentType::payment(), Some(&usd(1)), Some(&long)).is_err());
    }

    #[test]
    fn contradicting_display_is_rejected() {
        let mut i = Intent::derived(
            IntentType::payment(),
            Some(usd(250_000)),
            Some("Unrelated Payee".into()),
        )
        .unwrap();
        assert!(i.check_display().is_ok());
        i.display.body = "$25.00 at Synthetic Coffee".into();
        assert!(i.check_display().is_err());
    }
}
