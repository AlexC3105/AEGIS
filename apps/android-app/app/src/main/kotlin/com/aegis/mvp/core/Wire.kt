package com.aegis.mvp.core

import kotlinx.serialization.Serializable

/**
 * Device-side wire shapes from `docs/wire-contract.md`. The backend
 * rejects unknown request fields, so optional fields default to null and the client
 * JSON configuration omits nulls.
 */

@Serializable
data class ClaimedDto(
    val os_tier: String,
    val attestation_ok: Boolean,
    val rooted_jailbroken_flag: Boolean,
    val app_version: String,
    val app_build_hash_hex: String,
)

@Serializable
data class EnrollRequestDto(
    val enrollment_code: String,
    val user_id_hex: String,
    val public_key_b64: String,
    val pop_signature_der_b64: String,
    val claimed: ClaimedDto,
    val attestation_evidence_b64: String? = null,
)

@Serializable
data class EnrollResponseDto(
    val device_id_hex: String,
    val user_id_hex: String,
    val device_token: String,
    val hardware_assurance: String,
    val trust_tier_at_enroll: String,
    val enrolled_at_ms: Long,
)

@Serializable
data class PendingChallengeDto(
    val challenge_id_hex: String,
    val partner_id_hex: String,
    val canonical_b64: String,
    val transcript_digest_hex: String,
    val expires_at_ms: Long,
)

@Serializable
data class DeviceStateDto(
    val os_tier: String,
    val attestation_ok: Boolean,
    val rooted_jailbroken_flag: Boolean,
    val app_version: String,
    val app_build_hash_hex: String,
    val trust_tier_at_enroll: String,
)

@Serializable
data class DeviceAssertionRequestDto(
    val challenge_id_hex: String,
    val signature_der_b64: String,
    val device_state: DeviceStateDto,
)

@Serializable
data class DeviceAssertionResponseDto(val assertion_jws: String)

@Serializable
data class DeviceRevokeRequestDto(
    val issued_at_ms: Long,
    val signature_der_b64: String,
)

@Serializable
data class DeviceRevokeResponseDto(val revoked_at_ms: Long)

/** Device endpoints. Implemented by the Ktor client, faked in tests. */
interface DeviceApi {
    suspend fun enroll(req: EnrollRequestDto): EnrollResponseDto
    suspend fun pendingChallenges(deviceToken: String): List<PendingChallengeDto>
    suspend fun submitAssertion(deviceToken: String, req: DeviceAssertionRequestDto): DeviceAssertionResponseDto
    suspend fun revoke(deviceToken: String, req: DeviceRevokeRequestDto): DeviceRevokeResponseDto
}
