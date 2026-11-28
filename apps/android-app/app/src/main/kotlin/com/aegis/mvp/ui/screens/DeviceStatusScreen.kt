package com.aegis.mvp.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aegis.mvp.data.EnrolledState
import com.aegis.mvp.di.AppContainer
import com.aegis.mvp.viewmodel.DeviceStatusViewModel

@Composable
fun DeviceStatusScreen(
    container: AppContainer,
    onEnroll: () -> Unit,
    onApprove: () -> Unit,
    onRevoke: () -> Unit,
) {
    val vm = remember { DeviceStatusViewModel.from(container) }
    val state by vm.state.collectAsStateWithLifecycle()

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("AEGIS", style = MaterialTheme.typography.headlineLarge)
            Spacer(modifier = Modifier.height(8.dp))
            Text("Device status", style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                vm.anchorKid?.let { "Pinned backend key id: $it" }
                    ?: "Backend trust anchor not configured. Approvals will fail closed.",
                style = MaterialTheme.typography.bodySmall,
                color = if (vm.anchorKid == null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onBackground,
            )
            Spacer(modifier = Modifier.height(24.dp))

            when (val s = state) {
                EnrolledState.NotEnrolled -> {
                    Text("Not enrolled.", style = MaterialTheme.typography.bodyMedium)
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(onClick = onEnroll) { Text("Enroll this device") }
                }
                is EnrolledState.Revoked -> {
                    Text("Device ${s.deviceIdHex.take(8)}… is revoked.", color = MaterialTheme.colorScheme.error)
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(onClick = onEnroll) { Text("Enroll again") }
                }
                is EnrolledState.Enrolled -> {
                    val e = s.enrollment
                    Text("Device id: ${e.deviceIdHex.take(8)}…", style = MaterialTheme.typography.bodyMedium)
                    Text("User id: ${e.userIdHex.take(8)}…", style = MaterialTheme.typography.bodyMedium)
                    Text("Status: active", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                    Text("Hardware assurance: ${e.hardwareAssuranceAtEnroll}", style = MaterialTheme.typography.bodyMedium)
                    Text("Trust tier at enrollment: ${e.trustTierAtEnroll}", style = MaterialTheme.typography.bodyMedium)
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        "Claims sent by this app, not verified by anyone: os tier ${e.osTierClaim}, " +
                            "key reported inside secure hardware ${if (e.attestationClaim) "yes" else "no"} (local Keystore report, not platform attestation). " +
                            "The app build hash is a simulated placeholder, not a hash of the APK.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (vm.isDebug) {
                        Text(
                            "Debug build: device credential (PIN) unlock and software keys are accepted.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(onClick = onApprove) { Text("Check for challenges") }
                    Spacer(modifier = Modifier.height(12.dp))
                    TextButton(onClick = onRevoke) { Text("Revoke device") }
                }
            }
        }
    }
}
