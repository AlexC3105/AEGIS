package com.aegis.mvp.viewmodel

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.aegis.mvp.core.EnrollmentFlow
import com.aegis.mvp.core.StepResult
import com.aegis.mvp.crypto.BiometricGate
import com.aegis.mvp.crypto.KeystoreManager
import com.aegis.mvp.data.DeviceRepository
import com.aegis.mvp.di.AppContainer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Enrollment: the user enters the code issued by the partner harness for this app's
 * synthetic user id. The flow generates the Keystore key, signs the proof of possession
 * through the OS prompt and posts `/v1/devices/enroll`.
 */
class EnrollmentViewModel(
    private val flow: EnrollmentFlow,
    private val keystore: KeystoreManager,
    private val gate: BiometricGate,
    private val repo: DeviceRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<EnrollmentUiState>(EnrollmentUiState.Idle)
    val state: StateFlow<EnrollmentUiState> = _state.asStateFlow()

    val userIdHex: String = repo.userIdHex()

    fun enroll(activity: FragmentActivity, code: String, text: BiometricGate.PromptText) {
        if (_state.value is EnrollmentUiState.Working) return
        _state.value = EnrollmentUiState.Working
        viewModelScope.launch {
            val alias = repo.keystoreAlias()
            val keys = keystore.deviceKeyStore(alias)
            val signer = gate.signer(activity, keystore, alias, text)
            val result = flow.enroll(code, userIdHex, keys, signer)
            _state.value = when (result) {
                is StepResult.Done -> EnrollmentUiState.Enrolled(result.value.deviceIdHex)
                StepResult.Cancelled -> EnrollmentUiState.Error("Prompt cancelled. Nothing was sent.")
                is StepResult.Failed -> EnrollmentUiState.Error(result.reason)
            }
        }
    }

    fun reset() {
        _state.value = EnrollmentUiState.Idle
    }

    companion object {
        fun from(c: AppContainer) = EnrollmentViewModel(
            flow = c.enrollmentFlow,
            keystore = c.keystoreManager,
            gate = c.biometricGate,
            repo = c.deviceRepository,
        )
    }
}

sealed interface EnrollmentUiState {
    data object Idle : EnrollmentUiState
    data object Working : EnrollmentUiState
    data class Enrolled(val deviceIdHex: String) : EnrollmentUiState
    data class Error(val message: String) : EnrollmentUiState
}
