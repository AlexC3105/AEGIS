package com.aegis.mvp.core

/** Shared fixtures and fakes for the ceremony tests. No Android or UniFFI types. */
object Fx {
    const val NOW = 1_800_000_000_000L
    val USER = ByteArray(16) { 0x33 }
    val DEVICE = ByteArray(16) { 0x44 }
    val PARTNER = ByteArray(16) { 0x22 }
    val CHALLENGE = ByteArray(16) { 0x11 }
    val NONCE = ByteArray(32) { 0x55 }
    /** Stand-in canonical bytes. The fake codec maps them to [decoded]. */
    val CANONICAL = "canonical-bytes-fixture".toByteArray()

    val anchor: TrustAnchor = TrustAnchor.parse("ab".repeat(32), "aegis-dev-0123456789abcdef", "aegis-local-dev")!!

    val enrollment = Enrollment(
        userIdHex = Encoding.hex(USER),
        deviceIdHex = Encoding.hex(DEVICE),
        deviceToken = "device-token-fixture",
        trustTierAtEnroll = "unverified",
        hardwareAssuranceAtEnroll = "unverified",
        osTierClaim = "standard",
        attestationClaim = true,
        appVersion = "0.1.0",
        appBuildHashHex = "77".repeat(32),
        enrolledAtMs = NOW - 1_000,
    )

    fun decoded(
        user: ByteArray = USER,
        device: ByteArray = DEVICE,
        expiresAt: Long = NOW + 60_000,
        issuedAt: Long = NOW - 1_000,
    ) = DecodedChallenge(
        version = 1,
        challengeId = CHALLENGE,
        partnerId = PARTNER,
        userId = user,
        deviceId = device,
        intentType = "payment",
        amount = Money("USD", 2500),
        party = "Acme Coffee",
        displayTitle = "Approve payment",
        displayBody = "$25.00 at Acme Coffee",
        audience = "aegis.trust.v1",
        issuedAtMs = issuedAt,
        expiresAtMs = expiresAt,
        nonce = NONCE,
    )

    fun pending(
        challengeIdHex: String = Encoding.hex(CHALLENGE),
        partnerIdHex: String = Encoding.hex(PARTNER),
        digestHex: String = Encoding.hex(Encoding.sha256(CANONICAL)),
    ) = PendingChallengeDto(
        challenge_id_hex = challengeIdHex,
        partner_id_hex = partnerIdHex,
        canonical_b64 = Encoding.b64(CANONICAL),
        transcript_digest_hex = digestHex,
        expires_at_ms = NOW + 60_000,
    )

    fun verified(outcome: String = "verified", profile: String = "portfolio-demo-v1") = VerifiedAssertion(
        assertionId = "assertion-from-verified-payload",
        challengeIdHex = Encoding.hex(CHALLENGE),
        partnerIdHex = Encoding.hex(PARTNER),
        outcome = outcome,
        outcomeReason = "ok_demo_profile_unverified_hardware",
        assuranceHardware = "unverified",
        assuranceUserVerification = "os_gated_unverified",
        assuranceProfile = profile,
        selfReportedOsTier = "standard",
        selfReportedSecureHardwareKey = true,
        selfReportedRooted = false,
        claimedAppVersion = "0.1.0",
        issuedAtMs = NOW,
        expiresAtMs = NOW + 30_000,
    )
}

class FakeCodec(
    var decodedValue: DecodedChallenge = Fx.decoded(),
    var decodeError: Exception? = null,
    var verifyResult: VerifiedAssertion = Fx.verified(),
    var verifyError: Exception? = null,
) : ChallengeCodec {
    val verifyCalls = mutableListOf<Pair<String, AssertionContext>>()

    override fun decode(canonical: ByteArray): DecodedChallenge {
        decodeError?.let { throw it }
        return decodedValue
    }

    override fun verify(jwsCompact: String, context: AssertionContext): VerifiedAssertion {
        verifyCalls += jwsCompact to context
        verifyError?.let { throw it }
        return verifyResult
    }
}

class FakeApi : DeviceApi {
    var pending: List<PendingChallengeDto> = listOf(Fx.pending())
    var jws = "header.payload.signature"
    var failSubmit = false
    val enrollCalls = mutableListOf<EnrollRequestDto>()
    val submitCalls = mutableListOf<Pair<String, DeviceAssertionRequestDto>>()
    val revokeCalls = mutableListOf<Pair<String, DeviceRevokeRequestDto>>()

    override suspend fun enroll(req: EnrollRequestDto): EnrollResponseDto {
        enrollCalls += req
        return EnrollResponseDto(
            device_id_hex = Encoding.hex(Fx.DEVICE),
            user_id_hex = req.user_id_hex,
            device_token = "issued-device-token",
            hardware_assurance = "unverified",
            trust_tier_at_enroll = "unverified",
            enrolled_at_ms = Fx.NOW,
        )
    }

    override suspend fun pendingChallenges(deviceToken: String) = pending

    override suspend fun submitAssertion(deviceToken: String, req: DeviceAssertionRequestDto): DeviceAssertionResponseDto {
        submitCalls += deviceToken to req
        if (failSubmit) throw IllegalStateException("backend down")
        return DeviceAssertionResponseDto(jws)
    }

    override suspend fun revoke(deviceToken: String, req: DeviceRevokeRequestDto): DeviceRevokeResponseDto {
        revokeCalls += deviceToken to req
        return DeviceRevokeResponseDto(Fx.NOW + 5)
    }
}

class RecordingSigner(private val outcome: SignOutcome) : PromptSigner {
    val inputs = mutableListOf<ByteArray>()
    override suspend fun sign(input: ByteArray): SignOutcome {
        inputs += input
        return outcome
    }
}

class FakeKeys : DeviceKeyStore {
    var deleted = 0
    val pk = byteArrayOf(0x04) + ByteArray(64) { 0x5a }
    override suspend fun generate() = GeneratedDeviceKey(pk, "standard", insideSecureHardware = true)
    override fun delete() { deleted++ }
}

class MemoryStore : EnrollmentStore {
    var saved: Enrollment? = null
    var revokedAt: Long? = null
    override fun current() = saved
    override fun save(enrollment: Enrollment) { saved = enrollment }
    override fun markRevoked(revokedAtMs: Long) { revokedAt = revokedAtMs }
}

val SIGNED = SignOutcome.Signed(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01), LocalAuthMethod.DEVICE_CREDENTIAL)
