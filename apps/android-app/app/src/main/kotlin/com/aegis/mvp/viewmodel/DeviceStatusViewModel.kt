package com.aegis.mvp.viewmodel

import androidx.lifecycle.ViewModel
import com.aegis.mvp.data.EnrolledState
import com.aegis.mvp.di.AppContainer
import kotlinx.coroutines.flow.StateFlow

class DeviceStatusViewModel(
    val state: StateFlow<EnrolledState>,
    val anchorKid: String?,
    val isDebug: Boolean,
) : ViewModel() {

    companion object {
        fun from(c: AppContainer): DeviceStatusViewModel = DeviceStatusViewModel(
            state = c.deviceRepository.state,
            anchorKid = c.trustAnchor?.kid,
            isDebug = c.gates.isDebug,
        )
    }
}
