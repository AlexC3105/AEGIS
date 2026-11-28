package com.aegis.mvp.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aegis.mvp.R
import com.aegis.mvp.core.EnrollmentFlow
import com.aegis.mvp.di.AppContainer
import com.aegis.mvp.ui.promptText
import com.aegis.mvp.viewmodel.EnrollmentUiState
import com.aegis.mvp.viewmodel.EnrollmentViewModel

@Composable
fun EnrollmentScreen(
    container: AppContainer,
    onEnrolled: () -> Unit,
) {
    val vm = remember { EnrollmentViewModel.from(container) }
    val state by vm.state.collectAsStateWithLifecycle()
    val activity = LocalContext.current as? FragmentActivity
    val text = promptText(container.gates, R.string.prompt_subtitle_enroll)
    var code by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(state) {
        if (state is EnrollmentUiState.Enrolled) onEnrolled()
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("Enroll this device", style = MaterialTheme.typography.headlineMedium)
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                "Ask the partner harness for an enrollment code for this user id. The code is " +
                    "single use and expires after 5 minutes.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text("User id (synthetic)", style = MaterialTheme.typography.labelMedium)
            SelectionContainer {
                Text(vm.userIdHex, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
            }
            Spacer(modifier = Modifier.height(16.dp))
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.trim() },
                label = { Text("Enrollment code") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                "A new device key is created in the Android Keystore. The OS prompt is shown " +
                    "to sign the proof of possession.",
                style = MaterialTheme.typography.bodySmall,
            )
            Spacer(modifier = Modifier.height(24.dp))

            when (val s = state) {
                EnrollmentUiState.Idle -> {
                    Button(
                        enabled = activity != null && EnrollmentFlow.isPlausibleCode(code),
                        onClick = { activity?.let { vm.enroll(it, code, text) } },
                    ) { Text("Enroll") }
                }
                EnrollmentUiState.Working -> {
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(8.dp))
                    Text("Enrolling…", style = MaterialTheme.typography.bodySmall)
                }
                is EnrollmentUiState.Enrolled -> {
                    Text("Enrolled. Device id:", style = MaterialTheme.typography.bodySmall)
                    Text(s.deviceIdHex, style = MaterialTheme.typography.bodySmall)
                }
                is EnrollmentUiState.Error -> {
                    Text(s.message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    Spacer(modifier = Modifier.height(12.dp))
                    Button(onClick = vm::reset) { Text("Try again") }
                }
            }
        }
    }
}
