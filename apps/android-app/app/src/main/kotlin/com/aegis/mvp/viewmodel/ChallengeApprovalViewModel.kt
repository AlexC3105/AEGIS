package com.aegis.mvp.viewmodel

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.aegis.mvp.core.ApprovalFlow
import com.aegis.mvp.core.DebugGates
import com.aegis.mvp.core.IntentPresentation
import com.aegis.mvp.core.IntentPresenter
import com.aegis.mvp.core.OutcomePresentation
import com.aegis.mvp.core.PreparedChallenge
import com.aegis.mvp.core.StepResult
import com.aegis.mvp.core.TrustAnchor
import com.aegis.mvp.crypto.BiometricGate
import com.aegis.mvp.crypto.KeystoreManager
import com.aegis.mvp.data.DeviceRepository
import com.aegis.mvp.di.AppContainer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Approval: fetch pending challenges with the device token, decode and check them
 * locally, render only the decoded record, sign after the OS prompt, submit, then verify
 * the returned assertion with the pinned trust anchor and render only the verified
 * payload. The logic lives in [ApprovalFlow]. This class only holds UI state.
 */
class ChallengeApprovalViewModel(
    private val flow: ApprovalFlow,
    private val keystore: KeystoreManager,
    private val gate: BiometricGate,
    private val repo: DeviceRepository,
    private val anchor: TrustAnchor?,
    val gates: DebugGates,
) : ViewModel() {

    private val _state = MutableStateFlow<ChallengeApprovalUiState>(ChallengeApprovalUiState.Idle)
    val state: StateFlow<ChallengeApprovalUiState> = _state.asStateFlow()

    // Debug-only simulated rooted claim. In release builds gates.canSimulateRooted is
    // false, the setter ignores calls and ApprovalFlow signs rooted=false regardless.
    // The toggle only changes the signed claim. It never bypasses the prompt or signing.
    private val _simulateRooted = MutableStateFlow(false)
    val simulateRooted: StateFlow<Boolean> = _simulateRooted.asStateFlow()

    fun setSimulateRooted(value: Boolean) {
        if (!gates.canSimulateRooted) return
        _simulateRooted.value = value
    }

    fun fetch() {
        if (_state.value is ChallengeApprovalUiState.Fetching) return
        val enrollment = repo.current()
        if (enrollment == null) {
            _state.value = ChallengeApprovalUiState.Error("Device is not enrolled. Enroll first.")
            return
        }
        _state.value = ChallengeApprovalUiState.Fetching
        viewModelScope.launch {
            _state.value = when (val r = flow.loadNext(enrollment)) {
                is StepResult.Done -> r.value?.let {
                    ChallengeApprovalUiState.AwaitingApproval(it, IntentPresenter.present(it))
                } ?: ChallengeApprovalUiState.NothingPending
                StepResult.Cancelled -> ChallengeApprovalUiState.Idle
                is StepResult.Failed -> ChallengeApprovalUiState.Error(r.reason)
            }
        }
    }

    fun approve(activity: FragmentActivity, text: BiometricGate.PromptText) {
        val current = _state.value as? ChallengeApprovalUiState.AwaitingApproval ?: return
        val enrollment = repo.current() ?: return
        _state.value = ChallengeApprovalUiState.Working
        viewModelScope.launch {
            val alias = repo.keystoreAlias()
            val signer = gate.signer(activity, keystore, alias, text)
            _state.value = when (
                val r = flow.approve(enrollment, current.prepared, anchor, _simulateRooted.value, signer)
            ) {
                is StepResult.Done -> ChallengeApprovalUiState.Outcome(r.value)
                StepResult.Cancelled -> current
                is StepResult.Failed -> ChallengeApprovalUiState.Error(r.reason)
            }
        }
    }

    companion object {
        fun from(c: AppContainer) = ChallengeApprovalViewModel(
            flow = c.approvalFlow,
            keystore = c.keystoreManager,
            gate = c.biometricGate,
            repo = c.deviceRepository,
            anchor = c.trustAnchor,
            gates = c.gates,
        )
    }
}

sealed interface ChallengeApprovalUiState {
    data object Idle : ChallengeApprovalUiState
    data object Fetching : ChallengeApprovalUiState
    data object NothingPending : ChallengeApprovalUiState
    data class AwaitingApproval(
        val prepared: PreparedChallenge,
        val intent: IntentPresentation,
    ) : ChallengeApprovalUiState
    data object Working : ChallengeApprovalUiState
    data class Outcome(val presentation: OutcomePresentation) : ChallengeApprovalUiState
    data class Error(val message: String) : ChallengeApprovalUiState
}
