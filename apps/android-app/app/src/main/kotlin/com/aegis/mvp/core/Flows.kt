package com.aegis.mvp.core

/** Public key and claims of a freshly generated device key. */
data class GeneratedDeviceKey(
    val publicKeySec1: ByteArray,
    val osTier: String,
    val insideSecureHardware: Boolean,
)

/** Generates and deletes the device key. The Android implementation uses the Keystore. */
interface DeviceKeyStore {
    suspend fun generate(): GeneratedDeviceKey
    fun delete()
}

/** Persists enrollment facts. The Android implementation uses app-private preferences. */
interface EnrollmentStore {
    fun current(): Enrollment?
    fun save(enrollment: Enrollment)
    fun markRevoked(revokedAtMs: Long)
}

data class AppIdentity(val appVersion: String, val appBuildHashHex: String)

sealed interface StepResult<out T> {
    data class Done<T>(val value: T) : StepResult<T>
    /** The user dismissed the OS prompt. Nothing was sent to the server. */
    data object Cancelled : StepResult<Nothing>
    data class Failed(val reason: String) : StepResult<Nothing>
}

class EnrollmentFlow(
    private val api: DeviceApi,
    private val store: EnrollmentStore,
    private val gates: DebugGates,
    private val app: AppIdentity,
) {
    companion object {
        private val CODE = Regex("^[A-Za-z0-9_-]{16,128}$")
        fun isPlausibleCode(code: String): Boolean = CODE.matches(code.trim())
    }

    suspend fun enroll(
        rawCode: String,
        userIdHex: String,
        keys: DeviceKeyStore,
        signer: PromptSigner,
    ): StepResult<Enrollment> {
        val code = rawCode.trim()
        if (!isPlausibleCode(code)) return StepResult.Failed("Enter the enrollment code from the partner harness.")
        val key = try {
            keys.generate()
        } catch (e: Exception) {
            return StepResult.Failed("Could not create a device key: ${e.message ?: e.javaClass.simpleName}")
        }
        if (!key.insideSecureHardware && !gates.allowSoftwareKey) {
            keys.delete()
            return StepResult.Failed("This device cannot produce a hardware-backed key.")
        }
        val popInput = CeremonyInputs.enrollmentPopInput(
            CeremonyInputs.enrollmentCodeHash(code),
            Encoding.unhex(userIdHex),
            key.publicKeySec1,
        )
        val signature = when (val s = signer.sign(popInput)) {
            is SignOutcome.Signed -> s.signatureDer
            SignOutcome.Cancelled -> { keys.delete(); return StepResult.Cancelled }
            is SignOutcome.Failed -> { keys.delete(); return StepResult.Failed("Signing failed: ${s.reason}") }
        }
        val claimed = ClaimedDto(
            os_tier = key.osTier,
            attestation_ok = key.insideSecureHardware,
            rooted_jailbroken_flag = false,
            app_version = app.appVersion,
            app_build_hash_hex = app.appBuildHashHex,
        )
        val resp = try {
            api.enroll(
                EnrollRequestDto(
                    enrollment_code = code,
                    user_id_hex = userIdHex,
                    public_key_b64 = Encoding.b64(key.publicKeySec1),
                    pop_signature_der_b64 = Encoding.b64(signature),
                    claimed = claimed,
                ),
            )
        } catch (e: Exception) {
            keys.delete()
            return StepResult.Failed("Enrollment was rejected or the backend is unreachable.")
        }
        if (!resp.user_id_hex.equals(userIdHex, ignoreCase = true)) {
            keys.delete()
            return StepResult.Failed("Backend answered for a different user.")
        }
        val enrollment = Enrollment(
            userIdHex = userIdHex.lowercase(),
            deviceIdHex = resp.device_id_hex.lowercase(),
            deviceToken = resp.device_token,
            trustTierAtEnroll = resp.trust_tier_at_enroll,
            hardwareAssuranceAtEnroll = resp.hardware_assurance,
            osTierClaim = claimed.os_tier,
            attestationClaim = claimed.attestation_ok,
            appVersion = app.appVersion,
            appBuildHashHex = app.appBuildHashHex,
            enrolledAtMs = resp.enrolled_at_ms,
        )
        store.save(enrollment)
        return StepResult.Done(enrollment)
    }
}

class ApprovalFlow(
    private val api: DeviceApi,
    private val codec: ChallengeCodec,
    private val clock: Clock,
    private val gates: DebugGates,
) {
    /** Fetches pending challenges and returns the first one that passes every local check. */
    suspend fun loadNext(enrollment: Enrollment): StepResult<PreparedChallenge?> {
        val pending = try {
            api.pendingChallenges(enrollment.deviceToken)
        } catch (e: Exception) {
            return StepResult.Failed("Could not fetch pending challenges.")
        }
        val first = pending.firstOrNull() ?: return StepResult.Done(null)
        return try {
            StepResult.Done(CeremonyRules.prepare(first, enrollment, codec, clock.nowMs()))
        } catch (e: CeremonyException) {
            StepResult.Failed(e.reason)
        }
    }

    suspend fun approve(
        enrollment: Enrollment,
        prepared: PreparedChallenge,
        anchor: TrustAnchor?,
        requestedRooted: Boolean,
        signer: PromptSigner,
    ): StepResult<OutcomePresentation> {
        if (anchor == null) return StepResult.Failed("Backend trust anchor is not configured in this build.")
        try {
            CeremonyRules.checkOwnership(prepared.decoded, enrollment)
            CeremonyRules.checkFreshness(prepared.decoded, clock.nowMs())
        } catch (e: CeremonyException) {
            return StepResult.Failed(e.reason)
        }
        val state = CeremonyRules.deviceState(enrollment, gates.effectiveRootedClaim(requestedRooted))
        val input = CeremonyInputs.signingInput(prepared.transcriptDigest, state)
        val signed = when (val s = signer.sign(input)) {
            is SignOutcome.Signed -> s
            SignOutcome.Cancelled -> return StepResult.Cancelled
            is SignOutcome.Failed -> return StepResult.Failed("Signing failed: ${s.reason}")
        }
        val jws = try {
            api.submitAssertion(
                enrollment.deviceToken,
                DeviceAssertionRequestDto(
                    challenge_id_hex = prepared.challengeIdHex,
                    signature_der_b64 = Encoding.b64(signed.signatureDer),
                    device_state = DeviceStateDto(
                        os_tier = state.osTier,
                        attestation_ok = state.attestationOk,
                        rooted_jailbroken_flag = state.rootedJailbrokenFlag,
                        app_version = state.appVersion,
                        app_build_hash_hex = state.appBuildHashHex,
                        trust_tier_at_enroll = state.trustTierAtEnroll,
                    ),
                ),
            ).assertion_jws
        } catch (e: Exception) {
            return StepResult.Failed("Submission was rejected or the backend is unreachable.")
        }
        val verified = try {
            codec.verify(jws, CeremonyRules.assertionContext(prepared, anchor, clock.nowMs()))
        } catch (e: Exception) {
            return StepResult.Failed("The returned assertion failed verification. Nothing is shown from it.")
        }
        return StepResult.Done(OutcomePresenter.present(verified, signed.method))
    }
}

class RevocationFlow(
    private val api: DeviceApi,
    private val store: EnrollmentStore,
    private val clock: Clock,
) {
    suspend fun revoke(enrollment: Enrollment, keys: DeviceKeyStore, signer: PromptSigner): StepResult<Long> {
        val issuedAt = clock.nowMs()
        val input = CeremonyInputs.deviceRevokeInput(Encoding.unhex(enrollment.deviceIdHex), issuedAt)
        val signature = when (val s = signer.sign(input)) {
            is SignOutcome.Signed -> s.signatureDer
            SignOutcome.Cancelled -> return StepResult.Cancelled
            is SignOutcome.Failed -> return StepResult.Failed("Signing failed: ${s.reason}")
        }
        val resp = try {
            api.revoke(enrollment.deviceToken, DeviceRevokeRequestDto(issuedAt, Encoding.b64(signature)))
        } catch (e: Exception) {
            return StepResult.Failed("Revocation was rejected or the backend is unreachable.")
        }
        store.markRevoked(resp.revoked_at_ms)
        // Best effort. The server-side revocation is authoritative.
        runCatching { keys.delete() }
        return StepResult.Done(resp.revoked_at_ms)
    }
}
