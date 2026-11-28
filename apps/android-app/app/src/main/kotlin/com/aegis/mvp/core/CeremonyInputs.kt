package com.aegis.mvp.core

import java.security.MessageDigest

/**
 * Kotlin mirrors of the 32-byte inputs the device key signs. Each one is reproduced from
 * the Rust source alone and pinned against the Rust vectors in unit tests:
 *
 *  - [signingInput] mirrors `aegis_crypto_core::assertion::signing_input`.
 *  - [enrollmentPopInput] mirrors `aegis_crypto_core::ceremony::enrollment_pop_input`.
 *  - [deviceRevokeInput] mirrors `aegis_crypto_core::ceremony::device_revoke_input`.
 *
 * The device signs each digest with `SHA256withECDSA`, exactly like the backend expects.
 */
object CeremonyInputs {

    private val SIGNING_INPUT_LABEL = "aegis.assertion.signing-input.v1".toByteArray(Charsets.US_ASCII)
    private val DEVICE_STATE_LABEL = "device-state.v1".toByteArray(Charsets.US_ASCII)
    private val ENROLL_POP_LABEL = "aegis.enroll.pop.v1".toByteArray(Charsets.US_ASCII)
    private val DEVICE_REVOKE_LABEL = "aegis.device.revoke.v1".toByteArray(Charsets.US_ASCII)

    /** Device state fields covered by `signing_input`. */
    data class DeviceStateClaims(
        val osTier: String,
        val attestationOk: Boolean,
        val rootedJailbrokenFlag: Boolean,
        val appVersion: String,
        val appBuildHashHex: String,
        val trustTierAtEnroll: String,
    )

    fun signingInput(transcriptDigest: ByteArray, state: DeviceStateClaims): ByteArray {
        require(transcriptDigest.size == 32) { "transcript digest must be 32 bytes" }
        val appBuildHash = Encoding.unhex(state.appBuildHashHex)
        require(appBuildHash.size == 32) { "app_build_hash must be 32 bytes" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(SIGNING_INPUT_LABEL)
        md.update(transcriptDigest)
        md.update(DEVICE_STATE_LABEL)
        md.putStr(state.osTier)
        md.update(byteArrayOf(if (state.attestationOk) 1 else 0))
        md.update(byteArrayOf(if (state.rootedJailbrokenFlag) 1 else 0))
        md.putStr(state.appVersion)
        md.update(appBuildHash)
        md.putStr(state.trustTierAtEnroll)
        return md.digest()
    }

    /** SHA-256 of the enrollment code as UTF-8. The server stores only this hash. */
    fun enrollmentCodeHash(code: String): ByteArray = Encoding.sha256(code.toByteArray(Charsets.UTF_8))

    fun enrollmentPopInput(codeHash: ByteArray, userId: ByteArray, publicKeySec1: ByteArray): ByteArray {
        require(codeHash.size == 32) { "code hash must be 32 bytes" }
        require(userId.size == 16) { "user id must be 16 bytes" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(ENROLL_POP_LABEL)
        md.update(codeHash)
        md.update(userId)
        md.update(u32Be(publicKeySec1.size))
        md.update(publicKeySec1)
        return md.digest()
    }

    fun deviceRevokeInput(deviceId: ByteArray, issuedAtMs: Long): ByteArray {
        require(deviceId.size == 16) { "device id must be 16 bytes" }
        require(issuedAtMs >= 0) { "issued_at_ms must be non-negative" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(DEVICE_REVOKE_LABEL)
        md.update(deviceId)
        md.update(u64Be(issuedAtMs))
        return md.digest()
    }

    private fun MessageDigest.putStr(s: String) {
        val bytes = s.toByteArray(Charsets.UTF_8)
        update(u32Be(bytes.size))
        update(bytes)
    }

    private fun u32Be(n: Int): ByteArray = ByteArray(4) { i -> ((n ushr (24 - 8 * i)) and 0xff).toByte() }

    private fun u64Be(n: Long): ByteArray = ByteArray(8) { i -> ((n ushr (56 - 8 * i)) and 0xff).toByte() }
}
