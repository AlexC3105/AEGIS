//! `Intent` and supporting types — what the user authorizes.
//!
//! See crypto-spec.md §2.3. The `display` field is the user-visible truth;
//! the partner's request payload MUST match what the user saw.

use crate::error::Result;
use crate::tlv::{Reader, Writer};
use serde::{Deserialize, Serialize};

// ---- Tags (crypto-spec.md Appendix A, pending freeze) ----
// Intent:
const TAG_INTENT_TYPE: u8 = 0x01;
const TAG_AMOUNT: u8 = 0x02;
const TAG_PARTY: u8 = 0x03;
const TAG_SCOPE_EXTRA: u8 = 0x04;
const TAG_DISPLAY: u8 = 0x05;

// Money (inner):
const TAG_MONEY_CURRENCY: u8 = 0x01;
const TAG_MONEY_VALUE: u8 = 0x02;

// DisplayText (inner):
const TAG_DISPLAY_TITLE: u8 = 0x01;
const TAG_DISPLAY_BODY: u8 = 0x02;

// Presence markers for optional Intent fields. The intent body begins with three bools
// that pin whether each optional field is present. This makes the field order rigid
// regardless of which optional fields are populated.
const TAG_PRESENCE_AMOUNT: u8 = 0x10;
const TAG_PRESENCE_PARTY: u8 = 0x11;
const TAG_PRESENCE_SCOPE_EXTRA: u8 = 0x12;

/// Coarse intent classification. Open-ended utf8 so partners can mint new types,
/// but the wire form is a length-prefixed string for canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentType(pub String);

impl IntentType {
    pub fn payment() -> Self {
        Self("payment".into())
    }
    pub fn card_unlock() -> Self {
        Self("card_unlock".into())
    }
    pub fn atm_withdrawal() -> Self {
        Self("atm_withdrawal".into())
    }
    pub fn step_up() -> Self {
        Self("step_up".into())
    }
    pub fn enroll_device() -> Self {
        Self("enroll_device".into())
    }
    pub fn revoke_device() -> Self {
        Self("revoke_device".into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Money {
    /// ISO 4217 alpha code (e.g., "USD", "EUR"). Uppercased by convention.
    pub currency: String,
    /// Value in the currency's minor units (e.g., cents for USD).
    pub value_minor_units: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayText {
    /// Short title shown above the body — e.g., "Approve payment".
    pub title: String,
    /// Detail body shown to the user — e.g., "$25.00 at Acme Coffee".
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intent {
    pub intent_type: IntentType,
    pub amount: Option<Money>,
    pub party: Option<String>,
    pub scope_extra: Option<Vec<u8>>,
    pub display: DisplayText,
}

impl Intent {
    /// Append the canonical TLV encoding of this Intent to `w`.
    pub fn encode_into(&self, w: &mut Writer) {
        // Three presence bools always present, in fixed order.
        w.write_bool(TAG_PRESENCE_AMOUNT, self.amount.is_some());
        w.write_bool(TAG_PRESENCE_PARTY, self.party.is_some());
        w.write_bool(TAG_PRESENCE_SCOPE_EXTRA, self.scope_extra.is_some());

        w.write_str(TAG_INTENT_TYPE, self.intent_type.as_str());

        if let Some(m) = &self.amount {
            w.write_composite(TAG_AMOUNT, |inner| {
                inner.write_str(TAG_MONEY_CURRENCY, &m.currency);
                inner.write_i64_be(TAG_MONEY_VALUE, m.value_minor_units);
            });
        }
        if let Some(p) = &self.party {
            w.write_str(TAG_PARTY, p);
        }
        if let Some(s) = &self.scope_extra {
            w.write_bytes(TAG_SCOPE_EXTRA, s);
        }

        w.write_composite(TAG_DISPLAY, |inner| {
            inner.write_str(TAG_DISPLAY_TITLE, &self.display.title);
            inner.write_str(TAG_DISPLAY_BODY, &self.display.body);
        });
    }

    /// Top-level canonical encoding (allocates a fresh buffer).
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode_into(&mut w);
        w.into_bytes()
    }

    /// Decode an Intent from a TLV reader. Consumes only this Intent's fields; trailing
    /// bytes in the caller's stream are the caller's responsibility.
    pub fn decode_from(r: &mut Reader) -> Result<Self> {
        let has_amount = r.read_bool(TAG_PRESENCE_AMOUNT)?;
        let has_party = r.read_bool(TAG_PRESENCE_PARTY)?;
        let has_scope_extra = r.read_bool(TAG_PRESENCE_SCOPE_EXTRA)?;

        let intent_type = IntentType(r.read_string(TAG_INTENT_TYPE)?);

        let amount = if has_amount {
            let mut m = r.read_composite(TAG_AMOUNT)?;
            let currency = m.read_string(TAG_MONEY_CURRENCY)?;
            let value_minor_units = m.read_i64_be(TAG_MONEY_VALUE)?;
            m.finish()?;
            Some(Money {
                currency,
                value_minor_units,
            })
        } else {
            None
        };

        let party = if has_party {
            Some(r.read_string(TAG_PARTY)?)
        } else {
            None
        };
        let scope_extra = if has_scope_extra {
            Some(r.read_bytes(TAG_SCOPE_EXTRA)?)
        } else {
            None
        };

        let mut d = r.read_composite(TAG_DISPLAY)?;
        let title = d.read_string(TAG_DISPLAY_TITLE)?;
        let body = d.read_string(TAG_DISPLAY_BODY)?;
        d.finish()?;
        let display = DisplayText { title, body };

        Ok(Intent {
            intent_type,
            amount,
            party,
            scope_extra,
            display,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let intent = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(intent)
    }

    /// SHA-256 digest of the canonical encoding. Used inside `TrustAssertion.intent_digest`
    /// (crypto-spec.md §7) so partners can pin "what the user approved" without re-serialization.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let bytes = self.canonical();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payment() -> Intent {
        Intent {
            intent_type: IntentType::payment(),
            amount: Some(Money {
                currency: "USD".into(),
                value_minor_units: 2500,
            }),
            party: Some("Acme Coffee".into()),
            scope_extra: None,
            display: DisplayText {
                title: "Approve payment".into(),
                body: "$25.00 at Acme Coffee".into(),
            },
        }
    }

    #[test]
    fn roundtrip_payment() {
        let i = sample_payment();
        let bytes = i.canonical();
        let i2 = Intent::decode(&bytes).unwrap();
        assert_eq!(i, i2);
    }

    #[test]
    fn roundtrip_minimal() {
        let i = Intent {
            intent_type: IntentType::step_up(),
            amount: None,
            party: None,
            scope_extra: None,
            display: DisplayText {
                title: "Confirm".into(),
                body: "Continue session?".into(),
            },
        };
        let bytes = i.canonical();
        let i2 = Intent::decode(&bytes).unwrap();
        assert_eq!(i, i2);
    }

    #[test]
    fn digest_is_deterministic() {
        let a = sample_payment().digest();
        let b = sample_payment().digest();
        assert_eq!(a, b);
    }

    #[test]
    fn digest_changes_with_amount() {
        let mut a = sample_payment();
        let d1 = a.digest();
        if let Some(m) = a.amount.as_mut() {
            m.value_minor_units = 2501;
        }
        let d2 = a.digest();
        assert_ne!(d1, d2);
    }
}
