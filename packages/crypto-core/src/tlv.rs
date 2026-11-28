//! Canonical TLV encoding primitives for AEGIS wire formats.
//!
//! Format (crypto-spec.md §2.2):
//!   field := tag (1 byte) || length (uvarint) || value
//!   uvarint := unsigned LEB128 (7-bit groups, continuation bit 0x80)
//!
//! Field order within each composite type is **fixed by the schema**, not by tag value.
//! Decoders MUST verify the tag matches the expected next field; out-of-order or unknown
//! tags are decoding errors. This makes the encoding rigid by design — schema evolution
//! goes through versioned types, not through tolerant parsing.

use crate::error::{Error, Result};

/// Maximum LEB128 length for a `u64`: ceil(64 / 7) = 10 bytes.
pub const UVARINT_MAX_LEN: usize = 10;

// ---------- Writer ----------

/// Append-only canonical TLV writer.
#[derive(Default, Debug, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn write_uvarint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.buf.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.buf.push(value as u8);
    }

    fn write_field_header(&mut self, tag: u8, value_len: usize) {
        self.buf.push(tag);
        self.write_uvarint(value_len as u64);
    }

    pub fn write_u8(&mut self, tag: u8, value: u8) {
        self.write_field_header(tag, 1);
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, tag: u8, value: bool) {
        self.write_u8(tag, if value { 1 } else { 0 });
    }

    pub fn write_u64_be(&mut self, tag: u8, value: u64) {
        self.write_field_header(tag, 8);
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_i64_be(&mut self, tag: u8, value: i64) {
        self.write_field_header(tag, 8);
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_bytes(&mut self, tag: u8, value: &[u8]) {
        self.write_field_header(tag, value.len());
        self.buf.extend_from_slice(value);
    }

    pub fn write_fixed16(&mut self, tag: u8, value: &[u8; 16]) {
        self.write_field_header(tag, 16);
        self.buf.extend_from_slice(value);
    }

    pub fn write_fixed32(&mut self, tag: u8, value: &[u8; 32]) {
        self.write_field_header(tag, 32);
        self.buf.extend_from_slice(value);
    }

    pub fn write_str(&mut self, tag: u8, value: &str) {
        self.write_bytes(tag, value.as_bytes());
    }

    /// Write a composite (nested) field. The closure populates a sub-writer; the resulting
    /// bytes become the value of a single TLV field at the outer level.
    pub fn write_composite<F>(&mut self, tag: u8, build: F)
    where
        F: FnOnce(&mut Writer),
    {
        let mut inner = Writer::new();
        build(&mut inner);
        let bytes = inner.into_bytes();
        self.write_bytes(tag, &bytes);
    }
}

// ---------- Reader ----------

#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn finish(self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::TrailingBytes {
                remaining: self.remaining(),
            })
        }
    }

    fn need(&self, n: usize) -> Result<()> {
        if self.remaining() < n {
            Err(Error::BufferTooShort {
                need: n - self.remaining(),
            })
        } else {
            Ok(())
        }
    }

    pub fn read_uvarint(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        for byte_idx in 0..UVARINT_MAX_LEN {
            self.need(1)?;
            let b = self.buf[self.pos];
            self.pos += 1;
            let chunk = (b & 0x7f) as u64;
            value = value
                .checked_add(chunk.checked_shl(shift).ok_or(Error::UvarintOverflow)?)
                .ok_or(Error::UvarintOverflow)?;
            if b & 0x80 == 0 {
                // Reject non-canonical multi-byte encodings of zero / trailing-zero chunks.
                if byte_idx > 0 && chunk == 0 {
                    return Err(Error::UvarintOverflow);
                }
                return Ok(value);
            }
            shift += 7;
            if shift >= 64 {
                return Err(Error::UvarintOverflow);
            }
        }
        Err(Error::UvarintUnterminated)
    }

    pub fn read_tag(&mut self) -> Result<u8> {
        self.need(1)?;
        let t = self.buf[self.pos];
        self.pos += 1;
        Ok(t)
    }

    fn expect_tag(&mut self, want: u8) -> Result<()> {
        let got = self.read_tag()?;
        if got != want {
            return Err(Error::UnexpectedTag { got, want });
        }
        Ok(())
    }

    fn read_value<'b>(&'b mut self) -> Result<&'a [u8]> {
        let len = self.read_uvarint()? as usize;
        self.need(len)?;
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_u8(&mut self, want: u8) -> Result<u8> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        if v.len() != 1 {
            return Err(Error::WrongLength {
                got: v.len(),
                want: 1,
            });
        }
        Ok(v[0])
    }

    pub fn read_bool(&mut self, want: u8) -> Result<bool> {
        let b = self.read_u8(want)?;
        match b {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::UnknownDiscriminant(other)),
        }
    }

    pub fn read_u64_be(&mut self, want: u8) -> Result<u64> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        if v.len() != 8 {
            return Err(Error::WrongLength {
                got: v.len(),
                want: 8,
            });
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(v);
        Ok(u64::from_be_bytes(buf))
    }

    pub fn read_i64_be(&mut self, want: u8) -> Result<i64> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        if v.len() != 8 {
            return Err(Error::WrongLength {
                got: v.len(),
                want: 8,
            });
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(v);
        Ok(i64::from_be_bytes(buf))
    }

    pub fn read_bytes(&mut self, want: u8) -> Result<Vec<u8>> {
        self.expect_tag(want)?;
        Ok(self.read_value()?.to_vec())
    }

    pub fn read_fixed16(&mut self, want: u8) -> Result<[u8; 16]> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        if v.len() != 16 {
            return Err(Error::WrongLength {
                got: v.len(),
                want: 16,
            });
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(v);
        Ok(out)
    }

    pub fn read_fixed32(&mut self, want: u8) -> Result<[u8; 32]> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        if v.len() != 32 {
            return Err(Error::WrongLength {
                got: v.len(),
                want: 32,
            });
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(v);
        Ok(out)
    }

    pub fn read_string(&mut self, want: u8) -> Result<String> {
        self.expect_tag(want)?;
        let v = self.read_value()?;
        Ok(String::from_utf8(v.to_vec())?)
    }

    /// Read a composite field as a sub-reader. The caller fully consumes the sub-reader and
    /// calls `finish()` to assert no trailing bytes within the composite.
    pub fn read_composite(&mut self, want: u8) -> Result<Reader<'_>> {
        self.expect_tag(want)?;
        let inner = self.read_value()?;
        Ok(Reader::new(inner))
    }

    /// Peek the next tag without consuming. Returns `None` if the buffer is empty.
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uvarint_roundtrip_small() {
        for value in [
            0u64,
            1,
            127,
            128,
            255,
            256,
            16383,
            16384,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let mut w = Writer::new();
            w.write_uvarint(value);
            let bytes = w.into_bytes();
            let mut r = Reader::new(&bytes);
            assert_eq!(r.read_uvarint().unwrap(), value, "value={}", value);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn uvarint_canonical_encoding_pinned() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (1, &[0x01]),
            (127, &[0x7f]),
            (128, &[0x80, 0x01]),
            (16384, &[0x80, 0x80, 0x01]),
        ];
        for (value, expected) in cases {
            let mut w = Writer::new();
            w.write_uvarint(*value);
            assert_eq!(
                w.as_bytes(),
                *expected,
                "uvarint({}) encoding mismatch",
                value
            );
        }
    }

    #[test]
    fn tag_mismatch_is_error() {
        let mut w = Writer::new();
        w.write_u8(0x05, 42);
        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        let err = r.read_u8(0x07).unwrap_err();
        assert!(matches!(
            err,
            Error::UnexpectedTag {
                got: 0x05,
                want: 0x07
            }
        ));
    }
}
