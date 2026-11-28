package com.aegis.mvp.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.aegis.mvp.core.DebugGates
import com.aegis.mvp.core.DeviceKeyStore
import com.aegis.mvp.core.GeneratedDeviceKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.InvalidAlgorithmParameterException
import java.security.spec.ECGenParameterSpec

/**
 * Keystore key generation and signing.
 *
 *   - StrongBox is preferred, with TEE fallback.
 *   - Every signature needs a fresh OS authentication (`setUserAuthenticationParameters`
 *     with timeout 0). That API needs API 30, which is why `minSdk` is 30.
 *   - Release builds accept only `AUTH_BIOMETRIC_STRONG` and refuse keys outside secure
 *     hardware. Debug builds also accept `AUTH_DEVICE_CREDENTIAL` and software keys so
 *     emulators work. Both allowances come from [DebugGates], which is false in release.
 *   - The OS tier and secure-hardware facts are sent as claims only. The backend never
 *     treats them as verified hardware assurance.
 */
class KeystoreManager(private val gates: DebugGates) {

    /**
     * The trust tier classification we send to the backend, derived from [KeyInfo].
     * Matches `aegis_crypto_core::OsTier` discriminants.
     */
    enum class OsTier(val wire: String) {
        STRONG("strong"),
        STANDARD("standard"),
        SOFTWARE("software"),
    }

    data class GeneratedKey(
        val alias: String,
        val publicKey: PublicKey,
        val osTier: OsTier,
        val isInsideSecureHardware: Boolean,
    )

    /**
     * Generate a fresh P-256 keypair inside the Android Keystore.
     *
     * @throws SoftwareKeyNotAllowed if the device cannot produce a hardware-backed key.
     */
    fun generateEnrollmentKey(alias: String): GeneratedKey {
        val spec = baseKeyGenSpec(alias, preferStrongBox = true)
        val key = tryGenerate(spec) ?: run {
            // StrongBox refused; fall back to TEE.
            val fallback = baseKeyGenSpec(alias, preferStrongBox = false)
            tryGenerate(fallback) ?: throw SoftwareKeyNotAllowed
        }
        val info = retrieveKeyInfo(alias)
        val tier = classifyTier(info)
        if (tier == OsTier.SOFTWARE && !gates.allowSoftwareKey) {
            // Production posture: do not accept software-only keys in the normal flow.
            deleteKey(alias)
            throw SoftwareKeyNotAllowed
        }
        @Suppress("DEPRECATION")
        val insideHw = info.isInsideSecureHardware
        return GeneratedKey(
            alias = alias,
            publicKey = key.public,
            osTier = tier,
            isInsideSecureHardware = insideHw,
        )
    }

    /**
     * Encode the public key in SEC1 uncompressed form (65 bytes for P-256: 0x04 || X || Y).
     * This is the wire format the AEGIS backend stores in `devices.public_key`.
     */
    fun publicKeySec1(publicKey: PublicKey): ByteArray {
        val ec = publicKey as ECPublicKey
        val w = ec.w
        val xBytes = w.affineX.toByteArray().fixedLengthBigEndian(32)
        val yBytes = w.affineY.toByteArray().fixedLengthBigEndian(32)
        return ByteArray(1 + 32 + 32).also {
            it[0] = 0x04
            System.arraycopy(xBytes, 0, it, 1, 32)
            System.arraycopy(yBytes, 0, it, 33, 32)
        }
    }

    /**
     * Build a [Signature] object bound to the enrolled key. The signing call (which
     * actually requires the user's biometric/PIN) is performed inside the
     * [BiometricGate]'s `CryptoObject` callback; not here.
     */
    fun signatureForSigning(alias: String): Signature {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val pk = ks.getKey(alias, null) as PrivateKey
        return Signature.getInstance(ECDSA_WITH_SHA256).apply { initSign(pk) }
    }

    fun publicKeyForAlias(alias: String): PublicKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getCertificate(alias).publicKey
    }

    fun deleteKey(alias: String) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }

    // ---- internals ----

    /** Release: strong biometric only. Debug: device credential is also accepted. */
    private fun allowedAuthTypes(): Int {
        val strong = KeyProperties.AUTH_BIOMETRIC_STRONG
        return if (gates.allowDeviceCredential) strong or KeyProperties.AUTH_DEVICE_CREDENTIAL else strong
    }

    private fun baseKeyGenSpec(alias: String, preferStrongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(
                /* timeout = */ 0,
                /* type    = */ allowedAuthTypes(),
            )
            .apply {
                // setInvalidatedByBiometricEnrollment(true) requires biometric in the
                // allowed types. Skip in DEVICE_CREDENTIAL-only environments (debug
                // builds where biometric isn't Keystore-trusted).
                if (allowedAuthTypes() and KeyProperties.AUTH_BIOMETRIC_STRONG != 0) {
                    setInvalidatedByBiometricEnrollment(true)
                }
                if (preferStrongBox) {
                    setIsStrongBoxBacked(true)
                }
            }
            .build()

    private fun tryGenerate(spec: KeyGenParameterSpec): KeyPair? = try {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    } catch (_: StrongBoxUnavailableException) {
        null
    } catch (_: InvalidAlgorithmParameterException) {
        // Common when the requested auth type cannot be honored on this device
        // (e.g., AUTH_BIOMETRIC_STRONG with no Keystore-trusted enrollment).
        null
    } catch (e: ProviderException) {
        // Underlying Keystore / KeyMint failures surface here (HARDWARE_TYPE_UNAVAILABLE,
        // etc.). Treat as "this spec cannot be honored here" and let the caller fall
        // through to the next spec.
        android.util.Log.w("KeystoreManager", "key gen failed; falling through", e)
        null
    }

    private fun retrieveKeyInfo(alias: String): KeyInfo {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val pk = ks.getKey(alias, null) as PrivateKey
        val factory = KeyFactory.getInstance(pk.algorithm, ANDROID_KEYSTORE)
        return factory.getKeySpec(pk, KeyInfo::class.java)
    }

    private fun classifyTier(info: KeyInfo): OsTier {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // API 31+: security level is granular.
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> OsTier.STRONG
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> OsTier.STANDARD
                else -> OsTier.SOFTWARE
            }
        } else {
            // API 30: only the "inside secure hardware" boolean is available.
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) OsTier.STANDARD else OsTier.SOFTWARE
        }
    }

    private fun ByteArray.fixedLengthBigEndian(targetLen: Int): ByteArray {
        // Java BigInteger can prepend a sign byte; strip it and left-pad as needed.
        val src = if (size > targetLen && this[0] == 0.toByte()) copyOfRange(1, size) else this
        if (src.size == targetLen) return src
        require(src.size < targetLen) { "value too large for SEC1 coordinate" }
        return ByteArray(targetLen).also { System.arraycopy(src, 0, it, targetLen - src.size, src.size) }
    }

    /** [DeviceKeyStore] adapter bound to one alias, used by the enrollment and revocation flows. */
    fun deviceKeyStore(alias: String): DeviceKeyStore = object : DeviceKeyStore {
        override suspend fun generate(): GeneratedDeviceKey = withContext(Dispatchers.Default) {
            val key = generateEnrollmentKey(alias)
            GeneratedDeviceKey(
                publicKeySec1 = publicKeySec1(key.publicKey),
                osTier = key.osTier.wire,
                insideSecureHardware = key.isInsideSecureHardware,
            )
        }

        override fun delete() = deleteKey(alias)
    }

    object SoftwareKeyNotAllowed : Exception("software-only keystore is not permitted in normal flow")

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ECDSA_WITH_SHA256 = "SHA256withECDSA"
    }
}
