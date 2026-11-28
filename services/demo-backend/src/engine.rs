//! State transitions and the bounded profile policy.
//!
//! Every security-relevant operation opens exactly one `BEGIN IMMEDIATE` transaction on
//! the single writer connection, applies conditional updates, appends its audit record on
//! the same transaction and reports success only after COMMIT. COMMIT is the
//! linearization point. A failed COMMIT has an unknown outcome and is reported as
//! [`OpError::Unavailable`] without any retry.

use crate::store::{append_audit, chain_tail, id16, now_ms, Limiter, OpError};
use crate::AssuranceProfile;
use aegis_crypto_core::audit::{sign_checkpoint, AuditRecord, SignedCheckpoint};
use aegis_crypto_core::ceremony::{
    device_revoke_input, enrollment_code_hash, enrollment_pop_input, validate_device_public_key,
    verify_device_signature,
};
use aegis_crypto_core::{
    b64u, signing_input, Assurance, Challenge, ChallengeId, DeviceId, DeviceState, Intent,
    IntentType, Money, OsTier, PartnerId, SelfReportedDeviceState, TrustAssertion,
    TrustAssertionPayload, TrustOutcome, UserId, ASSERTION_VERSION, HARDWARE_UNVERIFIED,
    USER_VERIFICATION_OS_GATED,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::sync::Mutex;
use std::time::Duration;

pub(crate) const ENROLLMENT_CODE_TTL_MS: i64 = 300_000;
pub(crate) const ASSERTION_LIFETIME_MS: u64 = 30_000;
pub(crate) const REVOKE_FRESHNESS_MS: u64 = 300_000;
/// Prompts per device per minute, across every linked partner.
pub(crate) const DEVICE_PROMPTS_PER_MIN: u32 = 10;
pub(crate) const MAX_ACTIVE_LINKS_PER_DEVICE: i64 = 8;
const UNVERIFIED: &str = "unverified";

type Tx = Transaction<'static, Sqlite>;

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn tier_rank(t: OsTier) -> u8 {
    match t {
        OsTier::Software => 0,
        OsTier::Standard => 1,
        OsTier::Strong => 2,
    }
}

pub(crate) fn parse_tier(s: &str) -> Option<OsTier> {
    match s {
        "strong" => Some(OsTier::Strong),
        "standard" => Some(OsTier::Standard),
        "software" => Some(OsTier::Software),
        _ => None,
    }
}

/// Challenge lifetime per intent class.
fn lifetime_ms(intent_type: &str) -> u64 {
    match intent_type {
        "step_up" => 60_000,
        "atm_withdrawal" => 90_000,
        _ => 120_000,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caller {
    Partner([u8; 16]),
    Device([u8; 16]),
}

/// Decoded enrollment request. The key and proof of possession are checked after the
/// code was burned, inside the transaction.
pub(crate) struct EnrollFields {
    pub user: [u8; 16],
    pub public_key: Vec<u8>,
    pub pop_der: Vec<u8>,
    pub os_tier: OsTier,
    pub secure_hw: bool,
    pub rooted: bool,
    pub app_version: String,
}

pub(crate) struct ChallengeReq {
    pub user: [u8; 16],
    pub device: [u8; 16],
    pub intent_type: String,
    pub amount: Option<Money>,
    pub party: String,
}

pub(crate) struct Issued {
    pub challenge: Challenge,
    pub canonical: Vec<u8>,
}

/// Claims recorded at enrollment (claims only, never evidence).
pub(crate) struct Enrolled {
    pub os_tier: OsTier,
    pub secure_hw: bool,
    pub rooted: bool,
    pub tier_at_enroll: String,
}

/// The bounded policy, steps 7 to 10 of the verification order. Device claims can only
/// lower an outcome. Hardware assurance is never verified in this edition.
pub(crate) fn policy(
    profile: AssuranceProfile,
    enrolled: &Enrolled,
    ds: &DeviceState,
) -> (TrustOutcome, &'static str) {
    use TrustOutcome::*;
    if ds.trust_tier_at_enroll.as_str() != enrolled.tier_at_enroll {
        return (Denied, "enrolled_claim_mismatch");
    }
    if tier_rank(ds.os_tier) > tier_rank(enrolled.os_tier) {
        return (Denied, "device_state_tier_escalation");
    }
    if ds.rooted_jailbroken_flag || enrolled.rooted {
        return (Denied, "rooted_jailbroken_flag_set");
    }
    if tier_rank(ds.os_tier) < tier_rank(enrolled.os_tier) {
        return (StepUpRequired, "trust_tier_downgrade");
    }
    match profile {
        AssuranceProfile::Strict if !enrolled.secure_hw => (
            StepUpRequired,
            "enrollment_key_not_reported_in_secure_hardware",
        ),
        AssuranceProfile::Strict if !ds.attestation_ok => {
            (StepUpRequired, "key_not_reported_in_secure_hardware")
        }
        AssuranceProfile::Strict => (StepUpRequired, "hardware_assurance_unverified"),
        AssuranceProfile::PortfolioDemoV1 if enrolled.secure_hw && ds.attestation_ok => {
            (Verified, "ok_demo_profile_unverified_hardware")
        }
        AssuranceProfile::PortfolioDemoV1 => (Verified, "ok_demo_profile_software_key"),
    }
}

struct Ctx {
    caller: Caller,
    challenge: [u8; 16],
    partner: [u8; 16],
    user: [u8; 16],
    device: [u8; 16],
    digest: [u8; 32],
    nonce: [u8; 32],
}

pub(crate) struct Engine {
    pub writer: SqlitePool,
    pub reader: SqlitePool,
    pub key: SigningKey,
    pub kid: String,
    pub issuer: String,
    pub profile: AssuranceProfile,
    pub prompts: Mutex<Limiter>,
}

async fn abort<T>(tx: Tx, e: OpError) -> Result<T, OpError> {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = %err, "rollback failed");
    }
    Err(e)
}

async fn commit(tx: Tx) -> Result<(), OpError> {
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "commit failed, outcome unknown");
        OpError::Unavailable
    })
}

impl Engine {
    async fn begin(&self) -> Result<Tx, OpError> {
        Ok(self.writer.begin_with("BEGIN IMMEDIATE").await?)
    }

    pub async fn issue_enrollment_code(
        &self,
        partner: [u8; 16],
        user: [u8; 16],
    ) -> Result<(String, i64), OpError> {
        let code = Base64UrlUnpadded::encode_string(&random::<32>());
        let expires = now_ms() as i64 + ENROLLMENT_CODE_TTL_MS;
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO enrollment_codes (code_hash, partner_id, user_id, expires_at_ms) VALUES (?, ?, ?, ?)")
            .bind(enrollment_code_hash(&code).as_slice())
            .bind(partner.as_slice())
            .bind(user.as_slice())
            .bind(expires)
            .execute(&mut *tx)
            .await?;
        append_audit(
            &mut tx,
            "enrollment_code_issued",
            json!({"partner_id": hx(&partner), "user_id": hx(&user), "expires_at_ms": expires}),
        )
        .await?;
        commit(tx).await?;
        Ok((code, expires))
    }

    /// Burn the code first (conditional update), then validate. A rejection commits the
    /// burn with an `enrollment_rejected` record. Returns (device id, token, enrolled at).
    pub async fn enroll(
        &self,
        code: &str,
        fields: Result<EnrollFields, &'static str>,
    ) -> Result<([u8; 16], [u8; 16], String, i64), OpError> {
        let code_hash = enrollment_code_hash(code);
        // Read-only pre-check so unknown codes never queue on the writer.
        let known: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM enrollment_codes WHERE code_hash = ? AND used_at_ms IS NULL",
        )
        .bind(code_hash.as_slice())
        .fetch_optional(&self.reader)
        .await?;
        if known.is_none() {
            return Err(OpError::Unauthorized);
        }
        let now = now_ms() as i64;
        let mut tx = self.begin().await?;
        let burned: Option<(Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
            "UPDATE enrollment_codes SET used_at_ms = ? WHERE code_hash = ? AND used_at_ms IS NULL
             RETURNING partner_id, user_id, expires_at_ms",
        )
        .bind(now)
        .bind(code_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((partner, user, expires)) = burned else {
            return abort(tx, OpError::Unauthorized).await;
        };
        let (partner, user) = (id16(&partner)?, id16(&user)?);
        let rejection = match &fields {
            Err(why) => Some(*why),
            Ok(_) if now > expires => Some("code_expired"),
            Ok(f) if f.user != user => Some("user_mismatch"),
            Ok(f) if validate_device_public_key(&f.public_key).is_err() => {
                Some("invalid_public_key")
            }
            Ok(f) => {
                let input = enrollment_pop_input(&code_hash, &UserId(f.user), &f.public_key);
                verify_device_signature(&f.public_key, &input, &f.pop_der)
                    .err()
                    .map(|_| "pop_invalid")
            }
        };
        let f = match (rejection, fields) {
            (None, Ok(f)) => f,
            (why, _) => {
                let why = why.unwrap_or("malformed");
                append_audit(
                    &mut tx,
                    "enrollment_rejected",
                    json!({"partner_id": hx(&partner), "user_id": hx(&user), "reason": why}),
                )
                .await?;
                commit(tx).await?;
                return Err(OpError::Unauthorized);
            }
        };
        let device: [u8; 16] = random();
        let token = Base64UrlUnpadded::encode_string(&random::<32>());
        sqlx::query(
            "INSERT INTO devices (device_id, user_id, public_key, token_hash, claimed_os_tier,
               claimed_secure_hw, claimed_rooted, claimed_app_version, hardware_assurance,
               trust_tier_at_enroll, enrolled_by_partner, enrolled_at_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'unverified', 'unverified', ?, ?)",
        )
        .bind(device.as_slice())
        .bind(user.as_slice())
        .bind(f.public_key.as_slice())
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(f.os_tier.as_str())
        .bind(f.secure_hw)
        .bind(f.rooted)
        .bind(&f.app_version)
        .bind(partner.as_slice())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        upsert_link(&mut tx, partner, device, user, now).await?;
        append_audit(
            &mut tx,
            "device_enrolled",
            json!({
                "device_id": hx(&device), "user_id": hx(&user), "partner_id": hx(&partner),
                "hardware_assurance": UNVERIFIED, "trust_tier_at_enroll": UNVERIFIED,
                "claimed": {"os_tier": f.os_tier.as_str(), "attestation_ok": f.secure_hw,
                            "rooted_jailbroken_flag": f.rooted, "app_version": f.app_version},
            }),
        )
        .await?;
        commit(tx).await?;
        Ok((device, user, token, now))
    }

    /// Active device for a bearer token (read-only). Revoked devices do not authenticate.
    pub async fn device_for_token(&self, token: &str) -> Result<Option<[u8; 16]>, OpError> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT device_id FROM devices WHERE token_hash = ? AND revoked_at_ms IS NULL",
        )
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .fetch_optional(&self.reader)
        .await?;
        row.map(|r| id16(&r.0)).transpose()
    }

    /// The display is derived by the server (`Intent::derived`). Needs an active link from
    /// the caller to an active device owned by `user`, else a generic `NotFound`.
    pub async fn issue_challenge(
        &self,
        partner: [u8; 16],
        req: ChallengeReq,
    ) -> Result<Issued, OpError> {
        let intent = Intent::derived(
            IntentType(req.intent_type.clone()),
            req.amount,
            Some(req.party),
        )
        .map_err(|_| OpError::Invalid)?;
        let mut tx = self.begin().await?;
        let linked: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM partner_links l JOIN devices d ON d.device_id = l.device_id
             WHERE l.partner_id = ? AND l.device_id = ? AND l.status = 'active'
               AND d.user_id = ? AND l.user_id = d.user_id AND d.revoked_at_ms IS NULL",
        )
        .bind(partner.as_slice())
        .bind(req.device.as_slice())
        .bind(req.user.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        if linked.is_none() {
            return abort(tx, OpError::NotFound).await;
        }
        let allowed = self
            .prompts
            .lock()
            .map(|mut l| {
                l.allow(
                    &hx(&req.device),
                    DEVICE_PROMPTS_PER_MIN,
                    Duration::from_secs(60),
                )
            })
            .unwrap_or(false);
        if !allowed {
            return abort(tx, OpError::RateLimited).await;
        }
        let issued_at = now_ms();
        let expires_at = issued_at + lifetime_ms(&req.intent_type);
        let id: [u8; 16] = random();
        let nonce: [u8; 32] = random();
        let challenge = Challenge::new(
            ChallengeId(id),
            PartnerId(partner),
            UserId(req.user),
            DeviceId(req.device),
            intent,
            issued_at,
            expires_at,
            nonce,
        );
        let canonical = challenge.canonical();
        sqlx::query(
            "INSERT INTO challenges (challenge_id, partner_id, user_id, device_id, canonical, nonce,
               issued_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.as_slice())
        .bind(partner.as_slice())
        .bind(req.user.as_slice())
        .bind(req.device.as_slice())
        .bind(canonical.as_slice())
        .bind(nonce.as_slice())
        .bind(issued_at as i64)
        .bind(expires_at as i64)
        .execute(&mut *tx)
        .await?;
        append_audit(
            &mut tx,
            "challenge_issued",
            json!({
                "challenge_id": hx(&id), "partner_id": hx(&partner), "user_id": hx(&req.user),
                "device_id": hx(&req.device), "intent_type": req.intent_type,
                "issued_at_ms": issued_at, "expires_at_ms": expires_at,
            }),
        )
        .await?;
        commit(tx).await?;
        Ok(Issued {
            challenge,
            canonical,
        })
    }

    /// Own undecided, unexpired challenges whose link is active.
    #[allow(clippy::type_complexity)]
    pub async fn pending(
        &self,
        device: [u8; 16],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, Vec<u8>, i64)>, OpError> {
        Ok(sqlx::query_as(
            "SELECT c.challenge_id, c.partner_id, c.canonical, c.expires_at_ms FROM challenges c
             JOIN partner_links l ON l.partner_id = c.partner_id AND l.device_id = c.device_id
             WHERE c.device_id = ? AND c.consumed_at_ms IS NULL AND c.expires_at_ms > ?
               AND l.status = 'active' ORDER BY c.issued_at_ms ASC LIMIT 20",
        )
        .bind(device.as_slice())
        .bind(now_ms() as i64)
        .fetch_all(&self.reader)
        .await?)
    }

    /// Stored assertion of the partner's own challenge. Undecided gives `Pending`.
    pub async fn assertion_for(&self, partner: [u8; 16], id: [u8; 16]) -> Result<String, OpError> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT assertion_jws FROM challenges WHERE challenge_id = ? AND partner_id = ?",
        )
        .bind(id.as_slice())
        .bind(partner.as_slice())
        .fetch_optional(&self.reader)
        .await?;
        row.ok_or(OpError::NotFound)?.0.ok_or(OpError::Pending)
    }

    /// Verification order: authorize caller (else `NotFound`, nothing consumed), replay,
    /// expiry, consume, device and link active, signature, enrolled-claim consistency,
    /// rooted claim, profile policy, sign, store, audit, COMMIT.
    pub async fn verify(
        &self,
        caller: Caller,
        challenge: [u8; 16],
        signature_der: &[u8],
        ds: &DeviceState,
    ) -> Result<TrustAssertion, OpError> {
        let mut tx = self.begin().await?;
        #[allow(clippy::type_complexity)]
        let row: Option<(
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            i64,
            Option<i64>,
        )> = sqlx::query_as(
            "SELECT partner_id, user_id, device_id, canonical, nonce, expires_at_ms,
                        consumed_at_ms FROM challenges WHERE challenge_id = ?",
        )
        .bind(challenge.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((partner, user, device, canonical, nonce, expires, consumed)) = row else {
            return abort(tx, OpError::NotFound).await;
        };
        let ctx = Ctx {
            caller,
            challenge,
            partner: id16(&partner)?,
            user: id16(&user)?,
            device: id16(&device)?,
            digest: Sha256::digest(&canonical).into(),
            nonce: nonce
                .as_slice()
                .try_into()
                .map_err(|_| OpError::Internal("corrupt nonce".into()))?,
        };
        let authorized = match caller {
            Caller::Partner(p) => p == ctx.partner,
            Caller::Device(d) => d == ctx.device,
        };
        if !authorized {
            return abort(tx, OpError::NotFound).await;
        }
        if consumed.is_some() {
            return self
                .finish(
                    tx,
                    &ctx,
                    ds,
                    TrustOutcome::Denied,
                    "challenge_replay",
                    false,
                )
                .await;
        }
        let now = now_ms() as i64;
        let r = sqlx::query(
            "UPDATE challenges SET consumed_at_ms = ? WHERE challenge_id = ? AND consumed_at_ms IS NULL",
        )
        .bind(now)
        .bind(challenge.as_slice())
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() != 1 {
            return abort(tx, OpError::Internal("conditional consume failed".into())).await;
        }
        if now > expires {
            return self
                .finish(
                    tx,
                    &ctx,
                    ds,
                    TrustOutcome::Denied,
                    "challenge_expired",
                    true,
                )
                .await;
        }
        let (outcome, reason) = self.decide(&mut tx, &ctx, signature_der, ds).await?;
        self.finish(tx, &ctx, ds, outcome, reason, true).await
    }

    async fn decide(
        &self,
        tx: &mut Tx,
        ctx: &Ctx,
        signature_der: &[u8],
        ds: &DeviceState,
    ) -> Result<(TrustOutcome, &'static str), OpError> {
        use TrustOutcome::Denied;
        #[allow(clippy::type_complexity)]
        let dev: Option<(Vec<u8>, Vec<u8>, String, bool, bool, String, Option<i64>)> =
            sqlx::query_as(
                "SELECT user_id, public_key, claimed_os_tier, claimed_secure_hw, claimed_rooted,
                        trust_tier_at_enroll, revoked_at_ms FROM devices WHERE device_id = ?",
            )
            .bind(ctx.device.as_slice())
            .fetch_optional(&mut **tx)
            .await?;
        let Some((user, pk, tier, secure_hw, rooted, tier_at_enroll, revoked)) = dev else {
            return Ok((Denied, "device_not_found"));
        };
        if revoked.is_some() {
            return Ok((Denied, "device_revoked"));
        }
        if user.as_slice() != ctx.user {
            return Ok((Denied, "device_user_mismatch"));
        }
        let link: Option<(i64,)> = sqlx::query_as(
            "SELECT 1 FROM partner_links WHERE partner_id = ? AND device_id = ? AND status = 'active'",
        )
        .bind(ctx.partner.as_slice())
        .bind(ctx.device.as_slice())
        .fetch_optional(&mut **tx)
        .await?;
        if link.is_none() {
            return Ok((Denied, "partner_link_inactive"));
        }
        if verify_device_signature(&pk, &signing_input(&ctx.digest, ds), signature_der).is_err() {
            return Ok((Denied, "signature_invalid"));
        }
        let enrolled = Enrolled {
            os_tier: parse_tier(&tier).ok_or(OpError::Internal("corrupt tier".into()))?,
            secure_hw,
            rooted,
            tier_at_enroll,
        };
        Ok(policy(self.profile, &enrolled, ds))
    }

    /// Sign, store the assertion on the challenge (except for replays), audit, COMMIT.
    async fn finish(
        &self,
        mut tx: Tx,
        ctx: &Ctx,
        ds: &DeviceState,
        outcome: TrustOutcome,
        reason: &'static str,
        store: bool,
    ) -> Result<TrustAssertion, OpError> {
        let issued_at = now_ms();
        let payload = TrustAssertionPayload {
            v: ASSERTION_VERSION,
            iss: self.issuer.clone(),
            aud: hx(&ctx.partner),
            assertion_id: uuid::Uuid::new_v4().to_string(),
            challenge_id: hx(&ctx.challenge),
            partner_id: hx(&ctx.partner),
            outcome,
            outcome_reason: reason.into(),
            assurance: Assurance {
                hardware: HARDWARE_UNVERIFIED.into(),
                user_verification: USER_VERIFICATION_OS_GATED.into(),
                profile: self.profile.as_str().into(),
            },
            self_reported_device_state: SelfReportedDeviceState::from(ds),
            intent_digest: b64u(&ctx.digest),
            issued_at,
            expires_at: issued_at + ASSERTION_LIFETIME_MS,
            nonce_echo: b64u(&ctx.nonce),
        };
        let a = TrustAssertion::sign(payload, &self.kid, &self.key)?;
        if store {
            let r = sqlx::query(
                "UPDATE challenges SET decided_at_ms = ?, outcome = ?, assertion_jws = ?
                 WHERE challenge_id = ? AND assertion_jws IS NULL",
            )
            .bind(issued_at as i64)
            .bind(outcome.as_str())
            .bind(&a.compact)
            .bind(ctx.challenge.as_slice())
            .execute(&mut *tx)
            .await?;
            if r.rows_affected() != 1 {
                return abort(tx, OpError::Internal("assertion already stored".into())).await;
            }
        }
        let event = match outcome {
            TrustOutcome::Verified => "assertion_verified",
            TrustOutcome::StepUpRequired => "assertion_step_up",
            TrustOutcome::Denied => "assertion_denied",
        };
        append_audit(
            &mut tx,
            event,
            json!({
                "challenge_id": hx(&ctx.challenge), "partner_id": hx(&ctx.partner),
                "user_id": hx(&ctx.user), "device_id": hx(&ctx.device),
                "assertion_id": a.payload.assertion_id, "outcome": outcome.as_str(),
                "reason": reason, "profile": self.profile.as_str(),
                "submitted_by": match ctx.caller { Caller::Partner(_) => "partner", Caller::Device(_) => "device" },
            }),
        )
        .await?;
        commit(tx).await?;
        Ok(a)
    }

    /// Admin revocation. Unknown or already revoked devices give `NotFound`.
    pub async fn revoke_by_admin(&self, device: [u8; 16], reason: &str) -> Result<i64, OpError> {
        let now = now_ms() as i64;
        let mut tx = self.begin().await?;
        if !revoke_if_active(&mut tx, device, reason, now).await? {
            return abort(tx, OpError::NotFound).await;
        }
        append_audit(
            &mut tx,
            "device_revoked",
            json!({"device_id": hx(&device), "revoked_by": "admin", "reason": reason, "revoked_at_ms": now}),
        )
        .await?;
        commit(tx).await?;
        Ok(now)
    }

    /// Device-signed revocation over `device_revoke_input`, fresh within 300 s. Every
    /// failure is `Unauthorized`.
    pub async fn revoke_by_device(
        &self,
        device: [u8; 16],
        issued_at_ms: u64,
        signature_der: &[u8],
    ) -> Result<i64, OpError> {
        let now = now_ms();
        if now.abs_diff(issued_at_ms) > REVOKE_FRESHNESS_MS {
            return Err(OpError::Unauthorized);
        }
        let mut tx = self.begin().await?;
        let pk: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT public_key FROM devices WHERE device_id = ? AND revoked_at_ms IS NULL",
        )
        .bind(device.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let input = device_revoke_input(&DeviceId(device), issued_at_ms);
        let signed = pk
            .map(|(pk,)| verify_device_signature(&pk, &input, signature_der).is_ok())
            .unwrap_or(false);
        if !signed || !revoke_if_active(&mut tx, device, "device_signed", now as i64).await? {
            return abort(tx, OpError::Unauthorized).await;
        }
        append_audit(
            &mut tx,
            "device_revoked",
            json!({"device_id": hx(&device), "revoked_by": "device", "reason": "device_signed",
                   "signed_issued_at_ms": issued_at_ms, "revoked_at_ms": now}),
        )
        .await?;
        commit(tx).await?;
        Ok(now as i64)
    }

    /// Suspend the caller's own active link. Anything else is `NotFound`.
    pub async fn suspend_link(&self, partner: [u8; 16], device: [u8; 16]) -> Result<(), OpError> {
        let mut tx = self.begin().await?;
        let r = sqlx::query(
            "UPDATE partner_links SET status = 'suspended', updated_at_ms = ?
             WHERE partner_id = ? AND device_id = ? AND status = 'active'",
        )
        .bind(now_ms() as i64)
        .bind(partner.as_slice())
        .bind(device.as_slice())
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() != 1 {
            return abort(tx, OpError::NotFound).await;
        }
        append_audit(
            &mut tx,
            "link_suspended",
            json!({"partner_id": hx(&partner), "device_id": hx(&device)}),
        )
        .await?;
        commit(tx).await
    }

    /// Admin link provisioning to an active device, bounded per device.
    pub async fn provision_link(&self, partner: [u8; 16], device: [u8; 16]) -> Result<(), OpError> {
        let mut tx = self.begin().await?;
        let user: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT user_id FROM devices WHERE device_id = ? AND revoked_at_ms IS NULL",
        )
        .bind(device.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user,)) = user else {
            return abort(tx, OpError::NotFound).await;
        };
        let (exists, active): (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(SUM(partner_id = ?), 0), COALESCE(SUM(status = 'active'), 0)
             FROM partner_links WHERE device_id = ?",
        )
        .bind(partner.as_slice())
        .bind(device.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if exists == 0 && active >= MAX_ACTIVE_LINKS_PER_DEVICE {
            return abort(tx, OpError::LimitExceeded).await;
        }
        let user = id16(&user)?;
        upsert_link(&mut tx, partner, device, user, now_ms() as i64).await?;
        append_audit(
            &mut tx,
            "link_provisioned",
            json!({"partner_id": hx(&partner), "device_id": hx(&device), "user_id": hx(&user)}),
        )
        .await?;
        commit(tx).await
    }

    /// Standalone audit event (aggregated failed authentication) in its own transaction.
    pub async fn audit_event(
        &self,
        event_type: &'static str,
        event: serde_json::Value,
    ) -> Result<(), OpError> {
        let mut tx = self.begin().await?;
        append_audit(&mut tx, event_type, event).await?;
        commit(tx).await
    }

    /// Sign a checkpoint over the current head and record it, atomically.
    pub async fn checkpoint(&self) -> Result<SignedCheckpoint, OpError> {
        let mut tx = self.begin().await?;
        let (index, head) = chain_tail(&mut tx).await?;
        let time_ms = now_ms();
        let cp = sign_checkpoint(index, &head, time_ms, &self.kid, &self.key);
        append_audit(
            &mut tx,
            "audit_checkpoint",
            json!({"index": index, "head_hex": cp.head_hex, "time_ms": time_ms, "kid": cp.kid}),
        )
        .await?;
        commit(tx).await?;
        Ok(cp)
    }

    pub async fn audit_records(&self) -> Result<Vec<AuditRecord>, OpError> {
        let mut conn = self.reader.acquire().await?;
        Ok(crate::store::load_records(&mut conn).await?)
    }
}

async fn upsert_link(
    tx: &mut Tx,
    partner: [u8; 16],
    device: [u8; 16],
    user: [u8; 16],
    now: i64,
) -> Result<(), OpError> {
    sqlx::query(
        "INSERT INTO partner_links (partner_id, device_id, user_id, status, created_at_ms, updated_at_ms)
         VALUES (?, ?, ?, 'active', ?, ?)
         ON CONFLICT (partner_id, device_id) DO UPDATE SET status = 'active', updated_at_ms = excluded.updated_at_ms",
    )
    .bind(partner.as_slice())
    .bind(device.as_slice())
    .bind(user.as_slice())
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn revoke_if_active(
    tx: &mut Tx,
    device: [u8; 16],
    reason: &str,
    now: i64,
) -> Result<bool, OpError> {
    let r = sqlx::query(
        "UPDATE devices SET revoked_at_ms = ?, revocation_reason = ?
         WHERE device_id = ? AND revoked_at_ms IS NULL",
    )
    .bind(now)
    .bind(reason)
    .bind(device.as_slice())
    .execute(&mut **tx)
    .await?;
    Ok(r.rows_affected() == 1)
}
