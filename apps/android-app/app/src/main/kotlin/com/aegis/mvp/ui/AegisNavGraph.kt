package com.aegis.mvp.ui

import androidx.compose.runtime.Composable
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.aegis.mvp.di.AppContainer
import com.aegis.mvp.ui.screens.ChallengeApprovalScreen
import com.aegis.mvp.ui.screens.DeviceStatusScreen
import com.aegis.mvp.ui.screens.EnrollmentScreen
import com.aegis.mvp.ui.screens.RevocationScreen

/**
 * Single nav graph for the four MVP screens. No deep linking, no nested graphs —
 * keeping navigation shallow is part of the Phase 4.3 scope discipline.
 */
@Composable
fun AegisNavGraph(container: AppContainer) {
    val navController = rememberNavController()
    NavHost(navController = navController, startDestination = Routes.DEVICE_STATUS) {
        composable(Routes.ENROLLMENT) {
            EnrollmentScreen(
                container = container,
                onEnrolled = { navController.navigate(Routes.DEVICE_STATUS) { popUpTo(0) } },
            )
        }
        composable(Routes.DEVICE_STATUS) {
            DeviceStatusScreen(
                container = container,
                onEnroll = { navController.navigate(Routes.ENROLLMENT) },
                onApprove = { navController.navigate(Routes.CHALLENGE_APPROVAL) },
                onRevoke = { navController.navigate(Routes.REVOCATION) },
            )
        }
        composable(Routes.CHALLENGE_APPROVAL) {
            ChallengeApprovalScreen(
                container = container,
                onDone = { navController.popBackStack() },
            )
        }
        composable(Routes.REVOCATION) {
            RevocationScreen(
                container = container,
                onDone = { navController.popBackStack() },
            )
        }
    }
}

object Routes {
    const val ENROLLMENT = "enrollment"
    const val DEVICE_STATUS = "device_status"
    const val CHALLENGE_APPROVAL = "challenge_approval"
    const val REVOCATION = "revocation"
}
