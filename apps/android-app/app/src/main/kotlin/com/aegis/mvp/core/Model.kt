package com.aegis.mvp.core

/**
 * Plain Kotlin models used by the ceremony logic. They intentionally do not reference
 * Android or UniFFI types so that every rule can be exercised by JVM unit tests.
 */

data class Money(val currency: String, val minorUnits: Long)

/** A challenge as decoded from its canonical bytes by UniFFI `decodeChallenge`. */
class DecodedChallenge(
    val version: Int,
    val challengeId: ByteArray,
    val partnerId: ByteArray,
    val userId: ByteArray,
    val deviceId: ByteArray,
    val intentType: String,
    val amount: Money?,
    val party: String?,
    val displayTitle: String,
    val displayBody: String,
    val audience: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
    val nonce: ByteArray,
)

/**
 * Payload of an assertion that passed UniFFI `verifyAssertion` with the pinned key and the
 * full local context. Only the codec adapter should construct this type.
 */
data class VerifiedAssertion(
    val assertionId: String,
    val challengeIdHex: String,
    val partnerIdHex: String,
    val outcome: String,
    val outcomeReason: String,
    val assuranceHardware: String,
    val assuranceUserVerification: String,
    val assuranceProfile: String,
    val selfReportedOsTier: String,
    val selfReportedSecureHardwareKey: Boolean,
    val selfReportedRooted: Boolean,
    val claimedAppVersion: String,
    val issuedAtMs: Long,
    val expiresAtMs: Long,
)

/** Context handed to `verifyAssertion`. Every field is held locally, never taken from the server. */
data class AssertionContext(
    val anchor: TrustAnchor,
    val expectedPartnerIdHex: String,
    val expectedChallengeIdHex: String,
    val expectedNonceB64u: String,
    val expectedIntentDigestB64u: String,
    val nowMs: Long,
    val maxSkewMs: Long,
)

/**
 * The backend Ed25519 key, key id and issuer pinned through build configuration.
 * The app never fetches the key from the server.
 */
class TrustAnchor private constructor(
    val publicKey: ByteArray,
    val kid: String,
    val issuer: String,
    /** Assurance profiles this build accepts. Strict only unless explicitly configured. */
    val allowedProfiles: List<String>,
) {
    companion object {
        private val KID_OR_ISSUER = Regex("^[A-Za-z0-9._:-]{1,128}$")

        /** Returns null (fail closed) unless all three values are present and well formed. */
        val KNOWN_PROFILES = setOf("strict", "portfolio-demo-v1")

        fun parse(publicKeyHex: String, kid: String, issuer: String, allowedProfilesCsv: String = "strict"): TrustAnchor? {
            if (!Regex("^[0-9a-fA-F]{64}$").matches(publicKeyHex)) return null
            if (!KID_OR_ISSUER.matches(kid) || !KID_OR_ISSUER.matches(issuer)) return null
            val profiles = allowedProfilesCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            if (profiles.isEmpty() || profiles.any { it !in KNOWN_PROFILES }) return null
            return TrustAnchor(Encoding.unhex(publicKeyHex.lowercase()), kid, issuer, profiles.distinct())
        }
    }
}

/** Enrollment facts held by the app after a successful `/v1/devices/enroll`. */
data class Enrollment(
    val userIdHex: String,
    val deviceIdHex: String,
    val deviceToken: String,
    val trustTierAtEnroll: String,
    val hardwareAssuranceAtEnroll: String,
    val osTierClaim: String,
    val attestationClaim: Boolean,
    val appVersion: String,
    val appBuildHashHex: String,
    val enrolledAtMs: Long,
)

/** How the OS prompt reported the local unlock. This is a local fact, never server-verified. */
enum class LocalAuthMethod { BIOMETRIC, DEVICE_CREDENTIAL, UNKNOWN }

sealed interface SignOutcome {
    class Signed(val signatureDer: ByteArray, val method: LocalAuthMethod) : SignOutcome
    data object Cancelled : SignOutcome
    data class Failed(val reason: String) : SignOutcome
}

/** Signs a 32-byte input with the device key after the OS authentication prompt. */
fun interface PromptSigner {
    suspend fun sign(input: ByteArray): SignOutcome
}

/** Thin port over the UniFFI surface so the rules can be tested with fakes. */
interface ChallengeCodec {
    /** Decodes canonical bytes and enforces the display rule. Throws on any violation. */
    fun decode(canonical: ByteArray): DecodedChallenge

    /** Full contextual verification. Throws on any violation. */
    fun verify(jwsCompact: String, context: AssertionContext): VerifiedAssertion
}

fun interface Clock {
    fun nowMs(): Long
}

/** A ceremony step refused locally. [reason] is a short, user-presentable explanation. */
class CeremonyException(val reason: String, cause: Throwable? = null) : Exception(reason, cause)
