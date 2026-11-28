package com.aegis.mvp.data

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import com.aegis.mvp.core.Encoding
import com.aegis.mvp.core.Enrollment
import com.aegis.mvp.core.EnrollmentStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Local persistence for enrollment state, in app-private [SharedPreferences]
 * (`MODE_PRIVATE`, backups disabled in the manifest).
 *
 * Stored: the synthetic user id, the Keystore alias, the server-issued device id and
 * device token, `trust_tier_at_enroll` and the claims sent at enrollment.
 *
 * Known limitation: the device token is a bearer secret and is stored in app-private
 * storage only. It is not wrapped by a hardware-backed key. Every security-relevant device
 * action is also signed by the Keystore key through the OS prompt, so the token alone can
 * list pending challenges but cannot approve or revoke. A production client would wrap the
 * token with a Keystore key.
 */
class DeviceRepository(context: Context) : EnrollmentStore {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private val _state = MutableStateFlow(load())

    val state: StateFlow<EnrolledState> = _state.asStateFlow()

    /** Stable synthetic user identifier (16 random bytes, hex). Generated on first read. */
    fun userIdHex(): String {
        prefs.getString(KEY_USER_ID_HEX, null)?.let { return it }
        val fresh = randomHex(16)
        prefs.edit().putString(KEY_USER_ID_HEX, fresh).apply()
        return fresh
    }

    fun keystoreAlias(): String {
        prefs.getString(KEY_ALIAS, null)?.let { return it }
        val fresh = "aegis-device-${randomHex(8)}"
        prefs.edit().putString(KEY_ALIAS, fresh).apply()
        return fresh
    }

    override fun current(): Enrollment? = (_state.value as? EnrolledState.Enrolled)?.enrollment

    fun currentState(): EnrolledState = _state.value

    // commit() on purpose: the device token must be durable before the UI reports success.
    @SuppressLint("ApplySharedPref")
    override fun save(enrollment: Enrollment) {
        prefs.edit()
            .putString(KEY_USER_ID_HEX, enrollment.userIdHex)
            .putString(KEY_DEVICE_ID_HEX, enrollment.deviceIdHex)
            .putString(KEY_DEVICE_TOKEN, enrollment.deviceToken)
            .putString(KEY_TRUST_TIER_AT_ENROLL, enrollment.trustTierAtEnroll)
            .putString(KEY_HW_ASSURANCE_AT_ENROLL, enrollment.hardwareAssuranceAtEnroll)
            .putString(KEY_OS_TIER, enrollment.osTierClaim)
            .putBoolean(KEY_ATTESTATION_CLAIM, enrollment.attestationClaim)
            .putString(KEY_APP_VERSION, enrollment.appVersion)
            .putString(KEY_APP_BUILD_HASH_HEX, enrollment.appBuildHashHex)
            .putLong(KEY_ENROLLED_AT_MS, enrollment.enrolledAtMs)
            .putBoolean(KEY_REVOKED, false)
            .remove(KEY_REVOKED_AT_MS)
            .commit()
        _state.value = load()
    }

    /** Marks the device revoked and forgets the device token and key alias. */
    @SuppressLint("ApplySharedPref")
    override fun markRevoked(revokedAtMs: Long) {
        prefs.edit()
            .putBoolean(KEY_REVOKED, true)
            .putLong(KEY_REVOKED_AT_MS, revokedAtMs)
            .remove(KEY_DEVICE_TOKEN)
            .remove(KEY_ALIAS)
            .commit()
        _state.value = load()
    }

    private fun load(): EnrolledState {
        val deviceId = prefs.getString(KEY_DEVICE_ID_HEX, null) ?: return EnrolledState.NotEnrolled
        if (prefs.getBoolean(KEY_REVOKED, false)) {
            return EnrolledState.Revoked(deviceId, prefs.getLong(KEY_REVOKED_AT_MS, 0L))
        }
        val token = prefs.getString(KEY_DEVICE_TOKEN, null) ?: return EnrolledState.NotEnrolled
        return EnrolledState.Enrolled(
            Enrollment(
                userIdHex = prefs.getString(KEY_USER_ID_HEX, null) ?: return EnrolledState.NotEnrolled,
                deviceIdHex = deviceId,
                deviceToken = token,
                trustTierAtEnroll = prefs.getString(KEY_TRUST_TIER_AT_ENROLL, null) ?: return EnrolledState.NotEnrolled,
                hardwareAssuranceAtEnroll = prefs.getString(KEY_HW_ASSURANCE_AT_ENROLL, "unverified") ?: "unverified",
                osTierClaim = prefs.getString(KEY_OS_TIER, null) ?: return EnrolledState.NotEnrolled,
                attestationClaim = prefs.getBoolean(KEY_ATTESTATION_CLAIM, false),
                appVersion = prefs.getString(KEY_APP_VERSION, null) ?: return EnrolledState.NotEnrolled,
                appBuildHashHex = prefs.getString(KEY_APP_BUILD_HASH_HEX, null) ?: return EnrolledState.NotEnrolled,
                enrolledAtMs = prefs.getLong(KEY_ENROLLED_AT_MS, 0L),
            ),
        )
    }

    companion object {
        // v2: the v1 layout predates device tokens and is ignored.
        private const val PREFS = "aegis_device_repo_v2"
        private const val KEY_USER_ID_HEX = "user_id_hex"
        private const val KEY_DEVICE_ID_HEX = "device_id_hex"
        private const val KEY_DEVICE_TOKEN = "device_token"
        private const val KEY_ALIAS = "keystore_alias"
        private const val KEY_OS_TIER = "os_tier_claim"
        private const val KEY_ATTESTATION_CLAIM = "attestation_claim"
        private const val KEY_ENROLLED_AT_MS = "enrolled_at_ms"
        private const val KEY_APP_VERSION = "app_version"
        private const val KEY_APP_BUILD_HASH_HEX = "app_build_hash_hex"
        private const val KEY_TRUST_TIER_AT_ENROLL = "trust_tier_at_enroll"
        private const val KEY_HW_ASSURANCE_AT_ENROLL = "hardware_assurance_at_enroll"
        private const val KEY_REVOKED = "is_revoked"
        private const val KEY_REVOKED_AT_MS = "revoked_at_ms"

        private fun randomHex(byteLen: Int): String {
            val bytes = ByteArray(byteLen)
            java.security.SecureRandom().nextBytes(bytes)
            return Encoding.hex(bytes)
        }
    }
}

sealed interface EnrolledState {
    data object NotEnrolled : EnrolledState
    data class Enrolled(val enrollment: Enrollment) : EnrolledState
    data class Revoked(val deviceIdHex: String, val revokedAtMs: Long) : EnrolledState
}
