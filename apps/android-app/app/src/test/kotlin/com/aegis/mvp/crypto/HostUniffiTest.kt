package com.aegis.mvp.crypto

import com.aegis.mvp.core.AssertionContext
import com.aegis.mvp.core.Encoding
import com.aegis.mvp.core.TrustAnchor
import java.security.KeyPairGenerator
import java.security.Signature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import uniffi.aegis_uniffi.AegisException
import uniffi.aegis_uniffi.ChallengeRecord
import uniffi.aegis_uniffi.DisplayTextRecord
import uniffi.aegis_uniffi.IntentRecord
import uniffi.aegis_uniffi.MoneyRecord
import uniffi.aegis_uniffi.encodeChallenge

/**
 * Exercises the real UniFFI library built for the host (`target/debug/libaegis_uniffi`)
 * through JNA on the JVM. Skipped unless the Gradle build found both that library and a
 * desktop JNA dispatch library (`aegis.test.jnidispatch.dir` in local.properties).
 */
class HostUniffiTest {

    private val bridge = CryptoBridge()
    private val now = 1_800_000_000_000L

    @Before
    fun requireHostLibrary() {
        assumeTrue("host UniFFI library or JNA dispatch not configured", System.getProperty("aegis.host.uniffi") == "true")
    }

    private fun record(amountMinor: Long) = ChallengeRecord(
        v = 1u,
        challengeId = ByteArray(16) { 0x11 },
        partnerId = ByteArray(16) { 0x22 },
        userId = ByteArray(16) { 0x33 },
        deviceId = ByteArray(16) { 0x44 },
        intent = IntentRecord(
            intentType = "payment",
            amount = MoneyRecord("USD", amountMinor),
            party = "Acme Coffee",
            scopeExtra = null,
            display = DisplayTextRecord("Approve payment", "$25.00 at Acme Coffee"),
        ),
        audience = "aegis.trust.v1",
        issuedAt = 1_700_000_000_000u,
        expiresAt = 1_700_000_000_120u,
        nonce = ByteArray(32) { 0x55 },
    )

    @Test
    fun decodeAcceptsConsistentDisplayAndRejectsContradictingDisplay() {
        val ok = bridge.decode(encodeChallenge(record(2500)))
        assertEquals("$25.00 at Acme Coffee", ok.displayBody)
        assertEquals(2500L, ok.amount!!.minorUnits)
        // Same display text, but the signed amount says $2,500.00.
        val contradicting = encodeChallenge(record(250_000))
        assertThrows(AegisException::class.java) { bridge.decode(contradicting) }
    }

    private fun b64u(s: String) = Encoding.b64u(s.toByteArray(Charsets.UTF_8))

    @Test
    fun verifyAcceptsPinnedKidAndRejectsWrongKid() {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        // The X.509 SubjectPublicKeyInfo of an Ed25519 key ends with the 32 raw key bytes.
        val raw = kp.public.encoded.takeLast(32).toByteArray()
        val partner = "22".repeat(16)
        val challenge = "11".repeat(16)
        val nonce = Encoding.b64u(ByteArray(32) { 0x55 })
        val digest = Encoding.b64u(ByteArray(32) { 0x77 })
        val header = """{"alg":"EdDSA","kid":"aegis-dev-test","typ":"aegis-assertion+jws"}"""
        val payload = """{"v":2,"iss":"aegis-local-dev","aud":"$partner","assertion_id":"a-1",""" +
            """"challenge_id":"$challenge","partner_id":"$partner","outcome":"step_up_required",""" +
            """"outcome_reason":"hardware_assurance_unverified","assurance":{"hardware":"unverified",""" +
            """"user_verification":"os_gated_unverified","profile":"strict"},"self_reported_device_state":""" +
            """{"os_tier":"standard","secure_hardware_key":true,"rooted_jailbroken_flag":false,"app_version":"0.1.0"},""" +
            """"intent_digest":"$digest","issued_at":$now,"expires_at":${now + 30_000},"nonce_echo":"$nonce"}"""
        val signingInput = b64u(header) + "." + b64u(payload)
        val sig = Signature.getInstance("Ed25519").run {
            initSign(kp.private)
            update(signingInput.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val jws = signingInput + "." + Encoding.b64u(sig)

        fun ctx(kid: String, profiles: String = "strict") = AssertionContext(
            anchor = TrustAnchor.parse(Encoding.hex(raw), kid, "aegis-local-dev", profiles)!!,
            expectedPartnerIdHex = partner,
            expectedChallengeIdHex = challenge,
            expectedNonceB64u = nonce,
            expectedIntentDigestB64u = digest,
            nowMs = now + 1_000,
            maxSkewMs = 60_000,
        )

        // Positive control: the same JWS verifies with the pinned kid.
        val v = bridge.verify(jws, ctx("aegis-dev-test"))
        assertEquals("step_up_required", v.outcome)
        assertEquals("unverified", v.assuranceHardware)

        assertThrows(AegisException::class.java) { bridge.verify(jws, ctx("aegis-dev-other")) }
        // A build that accepts only the demonstration profile rejects a strict assertion,
        // and the profile list is enforced by the Rust verifier, not by UI code.
        assertThrows(AegisException::class.java) { bridge.verify(jws, ctx("aegis-dev-test", "portfolio-demo-v1")) }
    }
}
