package com.aegis.mvp.core

/** A pending challenge that passed every local check and may be shown and signed. */
class PreparedChallenge(
    val decoded: DecodedChallenge,
    /** SHA-256 of the canonical bytes, computed locally. */
    val transcriptDigest: ByteArray,
) {
    val challengeIdHex: String get() = Encoding.hex(decoded.challengeId)
    val partnerIdHex: String get() = Encoding.hex(decoded.partnerId)
}

/**
 * Local rules for the approval ceremony. Everything that is rendered or signed comes from
 * the decoded canonical bytes. The JSON fields of the pending list are only used to find
 * the challenge and are cross-checked against the decoded record.
 */
object CeremonyRules {

    const val AUDIENCE = "aegis.trust.v1"
    const val MAX_SKEW_MS = 60_000L

    fun prepare(
        pending: PendingChallengeDto,
        enrollment: Enrollment,
        codec: ChallengeCodec,
        nowMs: Long,
    ): PreparedChallenge {
        val canonical = try {
            Encoding.unb64(pending.canonical_b64)
        } catch (e: IllegalArgumentException) {
            throw CeremonyException("Challenge bytes are not valid base64.", e)
        }
        val decoded = try {
            codec.decode(canonical)
        } catch (e: Exception) {
            throw CeremonyException("Challenge rejected by the canonical decoder.", e)
        }
        val digest = Encoding.sha256(canonical)
        checkOwnership(decoded, enrollment)
        if (decoded.audience != AUDIENCE) throw CeremonyException("Challenge audience is not AEGIS.")
        if (!pending.challenge_id_hex.equals(Encoding.hex(decoded.challengeId), ignoreCase = true)) {
            throw CeremonyException("Challenge id in the list does not match the signed challenge.")
        }
        if (!pending.partner_id_hex.equals(Encoding.hex(decoded.partnerId), ignoreCase = true)) {
            throw CeremonyException("Partner id in the list does not match the signed challenge.")
        }
        if (!pending.transcript_digest_hex.equals(Encoding.hex(digest), ignoreCase = true)) {
            throw CeremonyException("Server transcript digest does not match the canonical bytes.")
        }
        checkFreshness(decoded, nowMs)
        return PreparedChallenge(decoded, digest)
    }

    /** The challenge must name this app's user and enrolled device. */
    fun checkOwnership(decoded: DecodedChallenge, enrollment: Enrollment) {
        if (!decoded.userId.contentEquals(Encoding.unhex(enrollment.userIdHex))) {
            throw CeremonyException("Challenge is for a different user. Refusing to sign.")
        }
        if (!decoded.deviceId.contentEquals(Encoding.unhex(enrollment.deviceIdHex))) {
            throw CeremonyException("Challenge is for a different device. Refusing to sign.")
        }
    }

    fun checkFreshness(decoded: DecodedChallenge, nowMs: Long) {
        if (nowMs >= decoded.expiresAtMs) throw CeremonyException("Challenge has expired.")
        if (decoded.issuedAtMs > nowMs + MAX_SKEW_MS) throw CeremonyException("Challenge is issued in the future.")
    }

    fun deviceState(enrollment: Enrollment, rooted: Boolean): CeremonyInputs.DeviceStateClaims =
        CeremonyInputs.DeviceStateClaims(
            osTier = enrollment.osTierClaim,
            attestationOk = enrollment.attestationClaim,
            rootedJailbrokenFlag = rooted,
            appVersion = enrollment.appVersion,
            appBuildHashHex = enrollment.appBuildHashHex,
            trustTierAtEnroll = enrollment.trustTierAtEnroll,
        )

    fun assertionContext(prepared: PreparedChallenge, anchor: TrustAnchor, nowMs: Long): AssertionContext =
        AssertionContext(
            anchor = anchor,
            expectedPartnerIdHex = prepared.partnerIdHex,
            expectedChallengeIdHex = prepared.challengeIdHex,
            expectedNonceB64u = Encoding.b64u(prepared.decoded.nonce),
            expectedIntentDigestB64u = Encoding.b64u(prepared.transcriptDigest),
            nowMs = nowMs,
            maxSkewMs = MAX_SKEW_MS,
        )
}

/**
 * Debug-only allowances, decided from a single boolean that production code takes from
 * `BuildConfig.DEBUG`. In a release build every allowance is false, so the rooted toggle,
 * device-credential unlock and software keys cannot be reached.
 */
class DebugGates(val isDebug: Boolean) {
    /** Accept PIN, pattern or password in addition to a strong biometric. */
    val allowDeviceCredential: Boolean get() = isDebug

    /** Accept a key that is not inside secure hardware (emulators). */
    val allowSoftwareKey: Boolean get() = isDebug

    /** Show the simulated rooted toggle. */
    val canSimulateRooted: Boolean get() = isDebug

    /** The rooted claim actually signed and sent. Always false outside debug builds. */
    fun effectiveRootedClaim(requested: Boolean): Boolean = isDebug && requested
}
