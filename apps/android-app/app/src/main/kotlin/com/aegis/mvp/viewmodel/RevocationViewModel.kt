package com.aegis.mvp.viewmodel

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.aegis.mvp.core.RevocationFlow
import com.aegis.mvp.core.StepResult
import com.aegis.mvp.crypto.BiometricGate
import com.aegis.mvp.crypto.KeystoreManager
import com.aegis.mvp.data.DeviceRepository
import com.aegis.mvp.di.AppContainer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Device-signed revocation: `device_revoke_input` signed after the OS prompt. */
class RevocationViewModel(
    private val flow: RevocationFlow,
    private val keystore: KeystoreManager,
    private val gate: BiometricGate,
    private val repo: DeviceRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<RevocationUiState>(RevocationUiState.Idle)
    val state: StateFlow<RevocationUiState> = _state.asStateFlow()

    fun revoke(activity: FragmentActivity, text: BiometricGate.PromptText) {
        if (_state.value is RevocationUiState.Working) return
        val enrollment = repo.current()
        if (enrollment == null) {
            _state.value = RevocationUiState.Error("No enrolled device to revoke.")
            return
        }
        _state.value = RevocationUiState.Working
        viewModelScope.launch {
            val alias = repo.keystoreAlias()
            val keys = keystore.deviceKeyStore(alias)
            val signer = gate.signer(activity, keystore, alias, text)
            _state.value = when (val r = flow.revoke(enrollment, keys, signer)) {
                is StepResult.Done -> RevocationUiState.Revoked
                StepResult.Cancelled -> RevocationUiState.Idle
                is StepResult.Failed -> RevocationUiState.Error(r.reason)
            }
        }
    }

    fun reset() {
        _state.value = RevocationUiState.Idle
    }

    companion object {
        fun from(c: AppContainer) = RevocationViewModel(
            flow = c.revocationFlow,
            keystore = c.keystoreManager,
            gate = c.biometricGate,
            repo = c.deviceRepository,
        )
    }
}

sealed interface RevocationUiState {
    data object Idle : RevocationUiState
    data object Working : RevocationUiState
    data object Revoked : RevocationUiState
    data class Error(val message: String) : RevocationUiState
}
