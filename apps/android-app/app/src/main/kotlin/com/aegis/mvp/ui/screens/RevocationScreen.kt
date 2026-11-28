package com.aegis.mvp.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aegis.mvp.R
import com.aegis.mvp.di.AppContainer
import com.aegis.mvp.ui.promptText
import com.aegis.mvp.viewmodel.RevocationUiState
import com.aegis.mvp.viewmodel.RevocationViewModel

@Composable
fun RevocationScreen(
    container: AppContainer,
    onDone: () -> Unit,
) {
    val vm = remember { RevocationViewModel.from(container) }
    val state by vm.state.collectAsStateWithLifecycle()
    val activity = LocalContext.current as? FragmentActivity
    val text = promptText(container.gates, R.string.prompt_subtitle_revoke)

    LaunchedEffect(state) {
        if (state is RevocationUiState.Revoked) onDone()
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("Revoke this device?", style = MaterialTheme.typography.headlineSmall)
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                "The revocation is signed by the device key after the OS prompt. Afterwards " +
                    "this device can no longer approve any AEGIS challenge, and a new " +
                    "enrollment is required.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(modifier = Modifier.height(32.dp))

            when (val s = state) {
                RevocationUiState.Idle -> {
                    Button(
                        enabled = activity != null,
                        onClick = { activity?.let { vm.revoke(it, text) } },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    ) { Text("Sign and revoke") }
                    Spacer(modifier = Modifier.height(12.dp))
                    TextButton(onClick = onDone) { Text("Cancel") }
                }
                RevocationUiState.Working -> {
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(8.dp))
                    Text("Revoking…", style = MaterialTheme.typography.bodySmall)
                }
                RevocationUiState.Revoked -> {
                    Text("Revoked.", style = MaterialTheme.typography.bodyMedium)
                }
                is RevocationUiState.Error -> {
                    Text(s.message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    Spacer(modifier = Modifier.height(12.dp))
                    Button(onClick = vm::reset) { Text("Try again") }
                    Spacer(modifier = Modifier.height(8.dp))
                    TextButton(onClick = onDone) { Text("Back") }
                }
            }
        }
    }
}
