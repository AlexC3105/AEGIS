package com.aegis.mvp.di

import android.content.Context
import com.aegis.mvp.BuildConfig
import com.aegis.mvp.core.AppIdentity
import com.aegis.mvp.core.ApprovalFlow
import com.aegis.mvp.core.Clock
import com.aegis.mvp.core.DebugGates
import com.aegis.mvp.core.Encoding
import com.aegis.mvp.core.EnrollmentFlow
import com.aegis.mvp.core.RevocationFlow
import com.aegis.mvp.core.TrustAnchor
import com.aegis.mvp.crypto.BiometricGate
import com.aegis.mvp.crypto.CryptoBridge
import com.aegis.mvp.crypto.KeystoreManager
import com.aegis.mvp.data.BackendClient
import com.aegis.mvp.data.DeviceRepository

/**
 * Manual dependency graph. Application scoped.
 *
 * The backend trust anchor (Ed25519 public key, key id, issuer) comes only from build
 * configuration. Release builds carry empty values, so [trustAnchor] is null and approval
 * fails closed.
 */
class AppContainer(appContext: Context) {

    val gates: DebugGates = DebugGates(isDebug = BuildConfig.DEBUG)

    val trustAnchor: TrustAnchor? = TrustAnchor.parse(
        publicKeyHex = BuildConfig.AEGIS_BACKEND_PUBKEY_HEX,
        kid = BuildConfig.AEGIS_BACKEND_KID,
        issuer = BuildConfig.AEGIS_ISSUER,
        allowedProfilesCsv = BuildConfig.AEGIS_ALLOWED_PROFILES,
    )

    val keystoreManager: KeystoreManager = KeystoreManager(gates)

    val biometricGate: BiometricGate = BiometricGate(gates)

    val cryptoBridge: CryptoBridge = CryptoBridge()

    val deviceRepository: DeviceRepository = DeviceRepository(appContext)

    val backendClient: BackendClient = BackendClient(baseUrl = BuildConfig.AEGIS_BACKEND_URL)

    val clock: Clock = Clock { System.currentTimeMillis() }

    /**
     * Simulated build hash: SHA-256 of "applicationId/versionName/versionCode". It is a
     * placeholder claim, not a hash of the APK, and is labelled as simulated in the UI.
     */
    val appBuildHashHex: String = Encoding.hex(
        Encoding.sha256(
            "${BuildConfig.APPLICATION_ID}/${BuildConfig.VERSION_NAME}/${BuildConfig.VERSION_CODE}".toByteArray(),
        ),
    )

    val appIdentity = AppIdentity(appVersion = BuildConfig.VERSION_NAME, appBuildHashHex = appBuildHashHex)

    val enrollmentFlow = EnrollmentFlow(backendClient, deviceRepository, gates, appIdentity)

    val approvalFlow = ApprovalFlow(backendClient, cryptoBridge, clock, gates)

    val revocationFlow = RevocationFlow(backendClient, deviceRepository, clock)
}
