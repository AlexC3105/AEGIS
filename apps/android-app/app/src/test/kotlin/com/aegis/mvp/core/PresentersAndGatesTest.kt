package com.aegis.mvp.core

import com.aegis.mvp.BuildConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PresentersAndGatesTest {

    @Test
    fun intentPresentationComesFromTheDecodedRecord() {
        val p = CeremonyRules.prepare(Fx.pending(), Fx.enrollment, FakeCodec(), Fx.NOW)
        val i = IntentPresenter.present(p)
        assertEquals("Approve payment", i.title)
        assertEquals("$25.00 at Acme Coffee", i.body)
        assertEquals("payment", i.intentType)
        assertEquals("25.00", i.amount)
        assertEquals("USD", i.currency)
        assertEquals("Acme Coffee", i.party)
    }

    @Test
    fun amountFormattingFollowsCurrencyDecimals() {
        assertEquals("25.00", IntentPresenter.formatAmount(Money("USD", 2500)))
        assertEquals("0.05", IntentPresenter.formatAmount(Money("EUR", 5)))
        assertEquals("1500", IntentPresenter.formatAmount(Money("JPY", 1500)))
    }

    @Test
    fun outcomeLabelsAreHonest() {
        val o = OutcomePresenter.present(Fx.verified(), LocalAuthMethod.DEVICE_CREDENTIAL)
        assertEquals("Verified", o.outcomeLabel)
        assertEquals("ok_demo_profile_unverified_hardware", o.reason)
        assertEquals("unverified", o.hardwareAssurance)
        assertEquals("device-gated, not independently verified", o.userVerification)
        assertTrue(o.profile.startsWith("portfolio-demo-v1"))
        assertTrue(o.claimedState.contains("not verified"))
    }

    @Test
    fun deviceCredentialApprovalIsNeverDescribedAsBiometric() {
        val label = OutcomePresenter.localApprovalLabel(LocalAuthMethod.DEVICE_CREDENTIAL)
        assertTrue(label.startsWith("Device credential"))
        assertTrue(label.endsWith("not biometric"))
        assertFalse(OutcomePresenter.localApprovalLabel(LocalAuthMethod.UNKNOWN).contains("iometric"))
        assertTrue(OutcomePresenter.localApprovalLabel(LocalAuthMethod.BIOMETRIC).contains("not verified by the server"))
    }

    @Test
    fun releaseGatesDisableEveryDebugAllowance() {
        val g = DebugGates(isDebug = false)
        assertFalse(g.allowDeviceCredential)
        assertFalse(g.allowSoftwareKey)
        assertFalse(g.canSimulateRooted)
        assertFalse(g.effectiveRootedClaim(true))
    }

    @Test
    fun debugGatesEnableDebugAllowances() {
        val g = DebugGates(isDebug = true)
        assertTrue(g.allowDeviceCredential && g.allowSoftwareKey && g.canSimulateRooted)
        assertTrue(g.effectiveRootedClaim(true))
        assertFalse(g.effectiveRootedClaim(false))
    }

    /**
     * Runs in both `testDebugUnitTest` and `testReleaseUnitTest`. In the release variant it
     * proves the gates are closed and the empty trust anchor fails closed.
     */
    @Test
    fun buildConfigDrivesGatesAndReleaseFailsClosed() {
        val g = DebugGates(BuildConfig.DEBUG)
        assertEquals(BuildConfig.DEBUG, g.allowDeviceCredential)
        assertEquals(BuildConfig.DEBUG, g.canSimulateRooted)
        if (!BuildConfig.DEBUG) {
            assertNull(TrustAnchor.parse(BuildConfig.AEGIS_BACKEND_PUBKEY_HEX, BuildConfig.AEGIS_BACKEND_KID, BuildConfig.AEGIS_ISSUER))
            assertEquals("", BuildConfig.AEGIS_BACKEND_URL)
        }
    }

    @Test
    fun trustAnchorProfilesDefaultToStrictAndFailClosed() {
        val key = "ab".repeat(32)
        assertEquals(listOf("strict"), TrustAnchor.parse(key, "aegis-dev-x", "aegis-local-dev")!!.allowedProfiles)
        assertEquals(
            listOf("strict", "portfolio-demo-v1"),
            TrustAnchor.parse(key, "aegis-dev-x", "aegis-local-dev", "strict,portfolio-demo-v1")!!.allowedProfiles,
        )
        assertNull(TrustAnchor.parse(key, "aegis-dev-x", "aegis-local-dev", ""))
        assertNull(TrustAnchor.parse(key, "aegis-dev-x", "aegis-local-dev", "lenient"))
    }

    @Test
    fun demoBannerIsShownForEveryDemoProfileOutcome() {
        for (outcome in listOf("verified", "step_up_required", "denied")) {
            val o = OutcomePresenter.present(Fx.verified(outcome = outcome), LocalAuthMethod.BIOMETRIC)
            val banner = o.demoBanner
            assertTrue("banner missing for $outcome", banner != null)
            assertTrue(banner!!.startsWith("DEMONSTRATION PROFILE:"))
            assertTrue(banner.contains("Hardware not verified."))
            assertFalse(banner.contains(";"))
            assertFalse(banner.contains("\u2014"))
        }
        assertTrue(
            OutcomePresenter.present(Fx.verified(), LocalAuthMethod.BIOMETRIC).demoBanner!!
                .contains("verified here is a demonstration result"),
        )
    }

    @Test
    fun demoBannerIsAbsentForStrict() {
        for (outcome in listOf("verified", "step_up_required", "denied")) {
            val o = OutcomePresenter.present(Fx.verified(outcome = outcome, profile = "strict"), LocalAuthMethod.BIOMETRIC)
            assertNull(o.demoBanner)
        }
    }

    @Test
    fun demoVerifiedHeadlineIsNeverSuccessStyled() {
        val demo = OutcomePresenter.present(Fx.verified(), LocalAuthMethod.BIOMETRIC)
        assertEquals("Verified", demo.outcomeLabel)
        assertEquals(HeadlineTone.DEMO, demo.headlineTone)
        val strict = OutcomePresenter.present(Fx.verified(profile = "strict"), LocalAuthMethod.BIOMETRIC)
        assertEquals(HeadlineTone.SUCCESS, strict.headlineTone)
        val unknown = OutcomePresenter.present(Fx.verified(profile = "lenient"), LocalAuthMethod.BIOMETRIC)
        assertFalse(unknown.headlineTone == HeadlineTone.SUCCESS)
        assertEquals(HeadlineTone.WARNING, OutcomePresenter.present(Fx.verified(outcome = "step_up_required"), LocalAuthMethod.BIOMETRIC).headlineTone)
        assertEquals(HeadlineTone.ERROR, OutcomePresenter.present(Fx.verified(outcome = "denied"), LocalAuthMethod.BIOMETRIC).headlineTone)
    }
}
