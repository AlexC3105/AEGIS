package com.aegis.mvp.crypto

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.aegis.mvp.core.DebugGates
import com.aegis.mvp.core.LocalAuthMethod
import com.aegis.mvp.core.PromptSigner
import com.aegis.mvp.core.SignOutcome
import java.security.Signature
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Wraps [BiometricPrompt] so every device-key signature is gated by the OS.
 *
 *  1. A [Signature] bound to the Keystore key goes into a [BiometricPrompt.CryptoObject].
 *  2. The OS authenticates the user and unlocks that Signature for one use.
 *  3. The 32-byte input is signed inside the success callback.
 *
 * Release builds allow only `BIOMETRIC_STRONG`. Debug builds also allow
 * `DEVICE_CREDENTIAL` so emulators can be used, and the resulting approval is reported as
 * a device-credential approval, never as biometric.
 */
class BiometricGate(private val gates: DebugGates) {

    data class PromptText(val title: String, val subtitle: String, val negative: String)

    fun allowedAuthenticators(): Int {
        val strong = BiometricManager.Authenticators.BIOMETRIC_STRONG
        return if (gates.allowDeviceCredential) {
            strong or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            strong
        }
    }

    fun canPrompt(activity: FragmentActivity): Boolean =
        BiometricManager.from(activity).canAuthenticate(allowedAuthenticators()) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /** A [PromptSigner] that signs with the Keystore key [alias] after the OS prompt. */
    fun signer(
        activity: FragmentActivity,
        keystore: KeystoreManager,
        alias: String,
        text: PromptText,
    ): PromptSigner = PromptSigner { input ->
        if (!canPrompt(activity)) return@PromptSigner SignOutcome.Failed("no allowed authenticator is enrolled")
        val signature = try {
            keystore.signatureForSigning(alias)
        } catch (e: Exception) {
            return@PromptSigner SignOutcome.Failed("device key unavailable")
        }
        prompt(activity, text, signature, input)
    }

    private suspend fun prompt(
        activity: FragmentActivity,
        text: PromptText,
        signature: Signature,
        input: ByteArray,
    ): SignOutcome = suspendCancellableCoroutine { cont ->
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (!cont.isActive) return
                val sig = result.cryptoObject?.signature
                val outcome = if (sig == null) {
                    SignOutcome.Failed("prompt returned no signature object")
                } else {
                    try {
                        sig.update(input)
                        SignOutcome.Signed(sig.sign(), methodOf(result.authenticationType))
                    } catch (e: Exception) {
                        SignOutcome.Failed("keystore refused to sign")
                    }
                }
                cont.resume(outcome)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (!cont.isActive) return
                val outcome = when (errorCode) {
                    BiometricPrompt.ERROR_USER_CANCELED,
                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_CANCELED,
                    -> SignOutcome.Cancelled
                    else -> SignOutcome.Failed(errString.toString())
                }
                cont.resume(outcome)
            }

            override fun onAuthenticationFailed() {
                // The OS lets the user retry. Do not resume here.
            }
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
        val auths = allowedAuthenticators()
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(text.title)
            .setSubtitle(text.subtitle)
            .setAllowedAuthenticators(auths)
            .apply {
                // A negative button is not allowed together with DEVICE_CREDENTIAL.
                if (auths and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
                    setNegativeButtonText(text.negative)
                }
                setConfirmationRequired(true)
            }
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        cont.invokeOnCancellation { prompt.cancelAuthentication() }
    }

    private fun methodOf(type: Int): LocalAuthMethod = when (type) {
        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC -> LocalAuthMethod.BIOMETRIC
        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL -> LocalAuthMethod.DEVICE_CREDENTIAL
        else -> LocalAuthMethod.UNKNOWN
    }
}
