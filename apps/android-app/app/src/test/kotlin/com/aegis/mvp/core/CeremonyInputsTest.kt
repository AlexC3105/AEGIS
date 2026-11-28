package com.aegis.mvp.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** Pins the Kotlin mirrors against the Rust vectors in crypto-core. */
class CeremonyInputsTest {

    private fun hex(b: ByteArray) = Encoding.hex(b)

    @Test
    fun signingInputMatchesRustSnapshot() {
        // crypto-core assertion tests: SNAPSHOT_SIGNING_INPUT
        val transcript = Encoding.unhex("8bdaba18e5affe6ffbb9a0abc25a36416110d086c46db8524e2692adf0965005")
        val state = CeremonyInputs.DeviceStateClaims(
            osTier = "strong",
            attestationOk = true,
            rootedJailbrokenFlag = false,
            appVersion = "0.1.0",
            appBuildHashHex = "77".repeat(32),
            trustTierAtEnroll = "strong",
        )
        assertEquals(
            "31c55232336ded65dee1a5b9227fa686d5b4fd5785a92d60b5f0ee3e8fa488fb",
            hex(CeremonyInputs.signingInput(transcript, state)),
        )
        // Every claim is bound: flipping the rooted flag changes the input.
        assertNotEquals(
            hex(CeremonyInputs.signingInput(transcript, state)),
            hex(CeremonyInputs.signingInput(transcript, state.copy(rootedJailbrokenFlag = true))),
        )
    }

    @Test
    fun enrollmentCodeHashMatchesRustVector() {
        assertEquals(
            "4632b1e9c5909a97a7cd2805ab9336f6975a4c197fb5e6c9edc8e1e82c5f2e99",
            hex(CeremonyInputs.enrollmentCodeHash("enroll-code-vector")),
        )
    }

    @Test
    fun enrollmentPopInputMatchesRustVector() {
        val pk = byteArrayOf(0x04) + ByteArray(32) { 0x11 } + ByteArray(32) { 0x22 }
        val pop = CeremonyInputs.enrollmentPopInput(
            CeremonyInputs.enrollmentCodeHash("enroll-code-vector"),
            ByteArray(16) { 0x33 },
            pk,
        )
        assertEquals("431b5ef09272fed6bfe3ea6ae3e5b4b22a8820f0737035712988b943a8695c78", hex(pop))
    }

    @Test
    fun deviceRevokeInputMatchesRustVector() {
        val rev = CeremonyInputs.deviceRevokeInput(ByteArray(16) { 0x44 }, 1_700_000_000_000L)
        assertEquals("eafa61b28c52a8e26f42ff318e4bb58e85d022f0e29a14b7a65370c16832ac12", hex(rev))
    }
}
