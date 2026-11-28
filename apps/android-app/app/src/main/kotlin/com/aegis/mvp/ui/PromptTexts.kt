package com.aegis.mvp.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.aegis.mvp.R
import com.aegis.mvp.core.DebugGates
import com.aegis.mvp.crypto.BiometricGate

/** Prompt text that never claims biometric when a device credential is also accepted. */
@Composable
fun promptText(gates: DebugGates, @StringRes subtitle: Int): BiometricGate.PromptText =
    BiometricGate.PromptText(
        title = stringResource(
            if (gates.allowDeviceCredential) R.string.prompt_title_device_lock else R.string.prompt_title_biometric,
        ),
        subtitle = stringResource(subtitle),
        negative = stringResource(R.string.prompt_negative),
    )
