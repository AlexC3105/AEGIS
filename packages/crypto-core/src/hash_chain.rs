//! Append-only hash chain for the AEGIS audit log.
//!
//! See crypto-spec.md §10. The simple chain rule is:
//!
//!   entry_n = SHA-256(entry_{n-1} || event_bytes_n)
//!   entry_0 = SHA-256(GENESIS_LABEL || event_bytes_0)
//!
//! Anchoring the chain head to an external transparency log is out of scope for this
//! crate (it is a backend deployment concern). This module provides only the in-memory /
//! incremental chain primitive and a verifier.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// Domain-separation label for the chain genesis. Hashed before the first event so a
/// later truncate-and-rewrite cannot silently substitute event 0.
pub const GENESIS_LABEL: &[u8] = b"aegis.audit.chain.v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEntry {
    pub index: u64,
    /// SHA-256 over the chain state up to and including this entry's event.
    pub head: [u8; 32],
    /// SHA-256 of the event bytes (the event itself is NOT stored here — the chain entry
    /// is metadata; the event payload lives in the audit-record table).
    pub event_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct HashChain {
    head: [u8; 32],
    next_index: u64,
    genesis: bool,
}

impl Default for HashChain {
    fn default() -> Self {
        Self::new()
    }
}

impl HashChain {
    pub fn new() -> Self {
        let mut h = Sha256::new();
        h.update(GENESIS_LABEL);
        let head: [u8; 32] = h.finalize().into();
        Self {
            head,
            next_index: 0,
            genesis: true,
        }
    }

    /// Resume from a known head and next index. Caller is responsible for sourcing these
    /// from a trusted store; this constructor does not re-validate the chain.
    pub fn resume(head: [u8; 32], next_index: u64) -> Self {
        Self {
            head,
            next_index,
            genesis: false,
        }
    }

    pub fn current_head(&self) -> [u8; 32] {
        self.head
    }

    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Append an event. Returns the resulting `ChainEntry`.
    pub fn append(&mut self, event_bytes: &[u8]) -> ChainEntry {
        let mut event_hasher = Sha256::new();
        event_hasher.update(event_bytes);
        let event_hash: [u8; 32] = event_hasher.finalize().into();

        let mut chain_hasher = Sha256::new();
        chain_hasher.update(self.head);
        chain_hasher.update(event_hash);
        let new_head: [u8; 32] = chain_hasher.finalize().into();

        let entry = ChainEntry {
            index: self.next_index,
            head: new_head,
            event_hash,
        };
        self.head = new_head;
        self.next_index += 1;
        self.genesis = false;
        entry
    }

    /// Verify a sequence of entries starting from a known prior head.
    /// `event_bytes_seq[i]` MUST correspond to `entries[i]`. Returns Ok(()) iff every entry
    /// reproduces from the previous head + event hash.
    pub fn verify_sequence(
        start_head: [u8; 32],
        entries: &[ChainEntry],
        event_bytes_seq: &[&[u8]],
    ) -> Result<()> {
        if entries.len() != event_bytes_seq.len() {
            return Err(Error::HashChainBroken { index: 0 });
        }
        let mut prev_head = start_head;
        for (i, entry) in entries.iter().enumerate() {
            let mut eh = Sha256::new();
            eh.update(event_bytes_seq[i]);
            let event_hash: [u8; 32] = eh.finalize().into();
            if event_hash != entry.event_hash {
                return Err(Error::HashChainBroken { index: entry.index });
            }
            let mut ch = Sha256::new();
            ch.update(prev_head);
            ch.update(event_hash);
            let computed_head: [u8; 32] = ch.finalize().into();
            if computed_head != entry.head {
                return Err(Error::HashChainBroken { index: entry.index });
            }
            prev_head = entry.head;
        }
        Ok(())
    }

    /// Hash of the genesis label — the initial head before any events are appended.
    pub fn genesis_head() -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(GENESIS_LABEL);
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_head_is_deterministic() {
        let a = HashChain::new();
        let b = HashChain::new();
        assert_eq!(a.current_head(), b.current_head());
        assert_eq!(a.current_head(), HashChain::genesis_head());
    }

    #[test]
    fn appending_changes_head() {
        let mut c = HashChain::new();
        let h0 = c.current_head();
        c.append(b"event-A");
        let h1 = c.current_head();
        c.append(b"event-B");
        let h2 = c.current_head();
        assert_ne!(h0, h1);
        assert_ne!(h1, h2);
    }

    #[test]
    fn entries_verify_against_genesis() {
        let mut c = HashChain::new();
        let start = HashChain::genesis_head();
        let events: Vec<&[u8]> = vec![b"a", b"b", b"c"];
        let entries: Vec<ChainEntry> = events.iter().map(|e| c.append(e)).collect();
        HashChain::verify_sequence(start, &entries, &events).unwrap();
    }

    #[test]
    fn tampering_an_event_breaks_chain() {
        let mut c = HashChain::new();
        let start = HashChain::genesis_head();
        let events: Vec<&[u8]> = vec![b"a", b"b", b"c"];
        let entries: Vec<ChainEntry> = events.iter().map(|e| c.append(e)).collect();
        let tampered_events: Vec<&[u8]> = vec![b"a", b"B-tampered", b"c"];
        let err = HashChain::verify_sequence(start, &entries, &tampered_events).unwrap_err();
        assert!(matches!(err, Error::HashChainBroken { .. }));
    }

    #[test]
    fn resume_then_append_chains_correctly() {
        let mut c1 = HashChain::new();
        let e1 = c1.append(b"first");
        let head_after_1 = c1.current_head();

        let mut c2 = HashChain::resume(head_after_1, 1);
        let e2 = c2.append(b"second");

        let events: Vec<&[u8]> = vec![b"first", b"second"];
        HashChain::verify_sequence(HashChain::genesis_head(), &[e1, e2], &events).unwrap();
    }
}
