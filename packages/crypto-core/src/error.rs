use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("buffer too short while decoding (need {need} more bytes)")]
    BufferTooShort { need: usize },

    #[error("trailing bytes after expected end-of-message ({remaining} remaining)")]
    TrailingBytes { remaining: usize },

    #[error("unexpected tag: got {got:#04x}, want {want:#04x}")]
    UnexpectedTag { got: u8, want: u8 },

    #[error("unknown enum discriminant {0:#04x}")]
    UnknownDiscriminant(u8),

    #[error("version mismatch: got {got}, want {want}")]
    VersionMismatch { got: u8, want: u8 },

    #[error("fixed-length field had wrong length: got {got}, want {want}")]
    WrongLength { got: usize, want: usize },

    #[error("utf-8 decoding failed")]
    Utf8(#[from] std::string::FromUtf8Error),

    #[error("uvarint overflow")]
    UvarintOverflow,

    #[error("uvarint did not terminate")]
    UvarintUnterminated,

    #[error("audience mismatch: got {got:?}, want {want:?}")]
    AudienceMismatch { got: String, want: String },

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("invalid public key encoding")]
    InvalidPublicKey,

    #[error("invalid signature encoding")]
    InvalidSignature,

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("base64 decoding failed")]
    Base64,

    #[error("hash chain inconsistent at index {index}")]
    HashChainBroken { index: u64 },

    #[error("signature crate error: {0}")]
    Signature(String),
    #[error("invalid intent: {0}")]
    InvalidIntent(&'static str),
    #[error("assertion rejected: {0}")]
    AssertionRejected(&'static str),
}

// Both p256::ecdsa::Error and ed25519_dalek::SignatureError resolve to the same underlying
// `signature::Error` type from the `signature` crate, so one From impl covers both.
// Use `.map_err(|_| Error::SignatureInvalid)` at call sites where the distinction matters.
impl From<signature::Error> for Error {
    fn from(e: signature::Error) -> Self {
        Error::Signature(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
