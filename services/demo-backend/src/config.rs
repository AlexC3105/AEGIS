//! Development configuration directory.
//!
//! `init-dev` creates the directory (0700) with:
//! - `signing-key.ed25519`: 32-byte Ed25519 seed, 0600
//! - `admin-token`: random bearer token, 0600
//! - `partners.json`: two synthetic partners `[{name, partner_id_hex, token}]`, 0600
//! - `backend-public.json`: `{public_key_hex, kid, issuer}`, the public pin (no secret)
//!
//! This is a development key model only. A production deployment would need an HSM or
//! KMS with rotation and out-of-band key publication, which this crate does not provide.

use anyhow::{bail, Context};
use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SIGNING_KEY_FILE: &str = "signing-key.ed25519";
pub const ADMIN_TOKEN_FILE: &str = "admin-token";
pub const PARTNERS_FILE: &str = "partners.json";
pub const PUBLIC_FILE: &str = "backend-public.json";
pub const DEFAULT_ISSUER: &str = "aegis-local-dev";

/// `"aegis-dev-"` followed by the first 16 hex characters of SHA-256(public key).
pub fn kid_for(vk: &VerifyingKey) -> String {
    format!(
        "aegis-dev-{}",
        &hex::encode(Sha256::digest(vk.to_bytes()))[..16]
    )
}

/// One synthetic partner credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartnerFixture {
    pub name: String,
    pub partner_id_hex: String,
    pub token: String,
}

/// Public pin for relying parties and verifier tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendPublic {
    pub public_key_hex: String,
    pub kid: String,
    pub issuer: String,
}

/// What `init-dev` prints. Contains no secret.
#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub public_key_hex: String,
    pub kid: String,
    pub issuer: String,
    pub config_dir: PathBuf,
    pub files: Vec<PathBuf>,
}

/// A loaded configuration directory.
pub struct LoadedConfig {
    pub dir: PathBuf,
    pub signing_key: SigningKey,
    pub kid: String,
    pub admin_token: String,
    pub partners: Vec<PartnerFixture>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Create a configuration directory. Refuses to overwrite an existing signing key.
pub fn init_dev(dir: &Path, issuer: &str) -> anyhow::Result<InitReport> {
    if dir.join(SIGNING_KEY_FILE).exists() {
        bail!("{} already holds a signing key", dir.display());
    }
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let seed: [u8; 32] = random();
    let vk = SigningKey::from_bytes(&seed).verifying_key();
    let partners: Vec<PartnerFixture> = ["partner-a", "partner-b"]
        .iter()
        .map(|name| PartnerFixture {
            name: (*name).into(),
            partner_id_hex: hex::encode(random::<16>()),
            token: Base64UrlUnpadded::encode_string(&random::<32>()),
        })
        .collect();
    let public = BackendPublic {
        public_key_hex: hex::encode(vk.to_bytes()),
        kid: kid_for(&vk),
        issuer: issuer.into(),
    };
    let files: Vec<PathBuf> = [
        SIGNING_KEY_FILE,
        ADMIN_TOKEN_FILE,
        PARTNERS_FILE,
        PUBLIC_FILE,
    ]
    .iter()
    .map(|f| dir.join(f))
    .collect();
    write_new(&files[0], &seed, 0o600)?;
    let admin = Base64UrlUnpadded::encode_string(&random::<32>());
    write_new(&files[1], admin.as_bytes(), 0o600)?;
    write_new(&files[2], &serde_json::to_vec_pretty(&partners)?, 0o600)?;
    write_new(&files[3], &serde_json::to_vec_pretty(&public)?, 0o644)?;
    Ok(InitReport {
        public_key_hex: public.public_key_hex,
        kid: public.kid,
        issuer: issuer.into(),
        config_dir: dir.to_path_buf(),
        files,
    })
}

fn check_private(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!("{} must not be readable by group or others", path.display());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl LoadedConfig {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        for f in [SIGNING_KEY_FILE, ADMIN_TOKEN_FILE, PARTNERS_FILE] {
            check_private(&dir.join(f))?;
        }
        let seed: [u8; 32] = fs::read(dir.join(SIGNING_KEY_FILE))
            .context("cannot read signing key")?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing key file must hold exactly 32 bytes"))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let admin_token = fs::read_to_string(dir.join(ADMIN_TOKEN_FILE))
            .context("cannot read admin token")?
            .trim()
            .to_string();
        if admin_token.len() < 32 {
            bail!("admin token is too short");
        }
        let partners: Vec<PartnerFixture> =
            serde_json::from_slice(&fs::read(dir.join(PARTNERS_FILE))?)
                .context("invalid partners.json")?;
        for p in &partners {
            if hex::decode(&p.partner_id_hex).map(|v| v.len()).unwrap_or(0) != 16 {
                bail!("partner_id_hex must be 16 bytes of hex");
            }
            if p.token.len() < 32 {
                bail!("partner token is too short");
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            kid: kid_for(&signing_key.verifying_key()),
            signing_key,
            admin_token,
            partners,
        })
    }

    pub fn public(&self, issuer: &str) -> BackendPublic {
        BackendPublic {
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
            kid: self.kid.clone(),
            issuer: issuer.into(),
        }
    }
}
