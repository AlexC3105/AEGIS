package com.aegis.mvp.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CeremonyRulesTest {

    private fun prepare(codec: FakeCodec = FakeCodec(), pending: PendingChallengeDto = Fx.pending(), now: Long = Fx.NOW) =
        CeremonyRules.prepare(pending, Fx.enrollment, codec, now)

    @Test
    fun acceptsOwnChallengeAndComputesDigestLocally() {
        val p = prepare()
        assertArrayEquals(Encoding.sha256(Fx.CANONICAL), p.transcriptDigest)
        assertEquals(Encoding.hex(Fx.CHALLENGE), p.challengeIdHex)
    }

    @Test
    fun rejectsChallengeForAnotherUser() {
        val e = assertThrows(CeremonyException::class.java) {
            prepare(FakeCodec(decodedValue = Fx.decoded(user = ByteArray(16) { 0x01 })))
        }
        assertTrue(e.reason.contains("different user"))
    }

    @Test
    fun rejectsChallengeForAnotherDevice() {
        val e = assertThrows(CeremonyException::class.java) {
            prepare(FakeCodec(decodedValue = Fx.decoded(device = ByteArray(16) { 0x02 })))
        }
        assertTrue(e.reason.contains("different device"))
    }

    @Test
    fun rejectsWhenDecoderRejects() {
        // For example a display that contradicts the signed fields.
        assertThrows(CeremonyException::class.java) {
            prepare(FakeCodec(decodeError = IllegalArgumentException("display mismatch")))
        }
    }

    @Test
    fun rejectsListEntriesThatDisagreeWithTheSignedBytes() {
        assertThrows(CeremonyException::class.java) { prepare(pending = Fx.pending(challengeIdHex = "99".repeat(16))) }
        assertThrows(CeremonyException::class.java) { prepare(pending = Fx.pending(partnerIdHex = "b2".repeat(16))) }
        assertThrows(CeremonyException::class.java) { prepare(pending = Fx.pending(digestHex = "00".repeat(32))) }
    }

    @Test
    fun rejectsExpiredAndFutureChallenges() {
        assertThrows(CeremonyException::class.java) {
            prepare(FakeCodec(decodedValue = Fx.decoded(expiresAt = Fx.NOW)))
        }
        assertThrows(CeremonyException::class.java) {
            prepare(FakeCodec(decodedValue = Fx.decoded(issuedAt = Fx.NOW + CeremonyRules.MAX_SKEW_MS + 1)))
        }
    }

    @Test
    fun assertionContextUsesOnlyLocalValues() {
        val p = prepare()
        val c = CeremonyRules.assertionContext(p, Fx.anchor, Fx.NOW + 10)
        assertEquals(Encoding.hex(Fx.PARTNER), c.expectedPartnerIdHex)
        assertEquals(Encoding.hex(Fx.CHALLENGE), c.expectedChallengeIdHex)
        // base64url without padding of the decoded nonce and of the local digest
        assertEquals("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU", c.expectedNonceB64u)
        assertEquals(Encoding.b64u(Encoding.sha256(Fx.CANONICAL)), c.expectedIntentDigestB64u)
        assertTrue(!c.expectedIntentDigestB64u.contains('='))
        assertEquals(60_000L, c.maxSkewMs)
        assertEquals(Fx.NOW + 10, c.nowMs)
    }

    @Test
    fun trustAnchorFailsClosedOnMissingOrMalformedValues() {
        assertEquals(null, TrustAnchor.parse("", "kid", "aegis-local-dev"))
        assertEquals(null, TrustAnchor.parse("ab".repeat(31), "kid", "aegis-local-dev"))
        assertEquals(null, TrustAnchor.parse("ab".repeat(32), "", "aegis-local-dev"))
        assertEquals(null, TrustAnchor.parse("ab".repeat(32), "kid", ""))
        assertEquals(32, TrustAnchor.parse("AB".repeat(32), "kid", "iss")!!.publicKey.size)
    }
}
