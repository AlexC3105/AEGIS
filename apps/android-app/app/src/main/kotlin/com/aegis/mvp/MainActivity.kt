package com.aegis.mvp

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import com.aegis.mvp.ui.AegisNavGraph
import com.aegis.mvp.ui.theme.AegisTheme

/**
 * Single-activity host. The four MVP screens are composed inside [AegisNavGraph].
 *
 * Extends `FragmentActivity` (not the lighter `androidx.activity.ComponentActivity`)
 * because AndroidX BiometricPrompt requires a FragmentActivity host to attach its
 * internal Fragment. ChallengeApprovalScreen does `LocalContext as? FragmentActivity`
 * to obtain this reference — if MainActivity is only a ComponentActivity, the cast
 * returns null and the Approve click silently does nothing.
 *
 * MainActivity intentionally holds no business logic; cryptographic operations live in
 * [com.aegis.mvp.crypto] and HTTP traffic in [com.aegis.mvp.data].
 */
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val container = (application as AegisApp).container
        setContent {
            AegisTheme {
                AegisNavGraph(container = container)
            }
        }
    }
}
