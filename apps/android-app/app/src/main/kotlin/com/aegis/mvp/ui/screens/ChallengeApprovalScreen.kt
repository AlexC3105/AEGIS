package com.aegis.mvp.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aegis.mvp.R
import com.aegis.mvp.core.HeadlineTone
import com.aegis.mvp.core.IntentPresentation
import com.aegis.mvp.core.OutcomePresentation
import com.aegis.mvp.di.AppContainer
import com.aegis.mvp.ui.promptText
import com.aegis.mvp.viewmodel.ChallengeApprovalUiState
import com.aegis.mvp.viewmodel.ChallengeApprovalViewModel

@Composable
fun ChallengeApprovalScreen(
    container: AppContainer,
    onDone: () -> Unit,
) {
    val vm = remember { ChallengeApprovalViewModel.from(container) }
    val state by vm.state.collectAsStateWithLifecycle()
    val activity = LocalContext.current as? FragmentActivity
    val text = promptText(vm.gates, R.string.prompt_subtitle_approve)

    LaunchedEffect(Unit) {
        if (state is ChallengeApprovalUiState.Idle) vm.fetch()
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
        ) {
            when (val s = state) {
                ChallengeApprovalUiState.Idle,
                ChallengeApprovalUiState.Fetching -> {
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(12.dp))
                    Text("Fetching pending challenges…", style = MaterialTheme.typography.bodyMedium)
                }
                ChallengeApprovalUiState.NothingPending -> {
                    Text("No pending challenge.", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Request one from the partner harness, then refresh.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Button(onClick = vm::fetch) { Text("Refresh") }
                    TextButton(onClick = onDone) { Text("Back") }
                }
                is ChallengeApprovalUiState.AwaitingApproval -> {
                    IntentDetails(s.intent)
                    Spacer(modifier = Modifier.height(24.dp))
                    if (vm.gates.canSimulateRooted) {
                        DebugRootedToggle(vm)
                        Spacer(modifier = Modifier.height(12.dp))
                    }
                    Button(
                        enabled = activity != null,
                        onClick = { activity?.let { vm.approve(it, text) } },
                    ) { Text("Approve") }
                    Spacer(modifier = Modifier.height(12.dp))
                    TextButton(onClick = onDone) { Text("Cancel") }
                }
                ChallengeApprovalUiState.Working -> {
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(12.dp))
                    Text("Signing, submitting and verifying…", style = MaterialTheme.typography.bodyMedium)
                }
                is ChallengeApprovalUiState.Outcome -> {
                    OutcomeDetails(s.presentation)
                    Spacer(modifier = Modifier.height(24.dp))
                    Button(onClick = onDone) { Text("Done") }
                }
                is ChallengeApprovalUiState.Error -> {
                    Text(s.message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    Spacer(modifier = Modifier.height(12.dp))
                    Button(onClick = vm::fetch) { Text("Retry") }
                    Spacer(modifier = Modifier.height(8.dp))
                    TextButton(onClick = onDone) { Text("Back") }
                }
            }
        }
    }
}

/** Every value here comes from the challenge decoded from its canonical bytes. */
@Composable
private fun IntentDetails(i: IntentPresentation) {
    Text(i.title, style = MaterialTheme.typography.titleLarge)
    Spacer(modifier = Modifier.height(8.dp))
    Text(i.body, style = MaterialTheme.typography.bodyLarge)
    Spacer(modifier = Modifier.height(16.dp))
    Field("Intent type", i.intentType)
    if (i.amount != null) Field("Amount", i.amount)
    if (i.currency != null) Field("Currency", i.currency)
    if (i.party != null) Field("Party", i.party)
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        "Shown from the signed challenge bytes decoded on this device.",
        style = MaterialTheme.typography.bodySmall,
    )
}

/** Every value here comes from the assertion verified with the pinned backend key. */
@Composable
private fun OutcomeDetails(p: OutcomePresentation) {
    if (p.demoBanner != null) {
        DemoBanner(p.demoBanner)
        Spacer(modifier = Modifier.height(16.dp))
    }
    val color = when (p.headlineTone) {
        HeadlineTone.SUCCESS -> Color(0xFF1E8E3E)
        HeadlineTone.DEMO -> MaterialTheme.colorScheme.onBackground
        HeadlineTone.WARNING -> Color(0xFFE08E0B)
        HeadlineTone.ERROR -> MaterialTheme.colorScheme.error
    }
    Text(p.outcomeLabel, style = MaterialTheme.typography.headlineMedium, color = color)
    Spacer(modifier = Modifier.height(8.dp))
    Field("Reason", p.reason)
    Field("Hardware assurance", p.hardwareAssurance)
    Field("User verification", p.userVerification)
    Field("Assurance profile", p.profile)
    Spacer(modifier = Modifier.height(8.dp))
    Text(p.claimedState, style = MaterialTheme.typography.bodySmall)
    Field("Local approval", p.localApproval)
    Field("Assertion id", p.assertionId)
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        "Shown only after the assertion was verified with the pinned backend key and this " +
            "challenge's partner, id, nonce and digest.",
        style = MaterialTheme.typography.bodySmall,
    )
}

/**
 * High-contrast, non-green banner for any result under the demonstration profile. Black text
 * on amber, announced to accessibility services as a heading.
 */
@Composable
private fun DemoBanner(message: String) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .semantics { heading() },
        color = Color(0xFFFFC107),
        contentColor = Color(0xFF000000),
        shape = MaterialTheme.shapes.small,
    ) {
        Text(
            message,
            modifier = Modifier.padding(16.dp),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
private fun Field(label: String, value: String) {
    Text("$label: $value", style = MaterialTheme.typography.bodyMedium)
}

/**
 * Debug builds only. The caller checks gates.canSimulateRooted, which is false in release
 * builds, so this Composable is never reached there.
 */
@Composable
private fun DebugRootedToggle(vm: ChallengeApprovalViewModel) {
    val rooted by vm.simulateRooted.collectAsStateWithLifecycle()
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        color = MaterialTheme.colorScheme.error.copy(alpha = 0.10f),
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "DEBUG BUILD ONLY: simulate a rooted device claim",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
                Text(
                    "Signs rooted_jailbroken_flag=true so the backend returns a real signed " +
                        "denied outcome. It does not bypass the OS prompt or signing, and it is " +
                        "not root detection.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                checked = rooted,
                onCheckedChange = vm::setSimulateRooted,
                colors = SwitchDefaults.colors(checkedThumbColor = MaterialTheme.colorScheme.error),
            )
        }
    }
}
