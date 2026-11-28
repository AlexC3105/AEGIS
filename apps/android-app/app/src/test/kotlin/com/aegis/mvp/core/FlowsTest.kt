package com.aegis.mvp.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FlowsTest {

    private val clock = Clock { Fx.NOW }
    private val prepared get() = CeremonyRules.prepare(Fx.pending(), Fx.enrollment, FakeCodec(), Fx.NOW)

    // ---- approval ------------------------------------------------------------------

    @Test
    fun promptCancellationSubmitsNothing() = runBlocking {
        val api = FakeApi()
        val codec = FakeCodec()
        val r = ApprovalFlow(api, codec, clock, DebugGates(true))
            .approve(Fx.enrollment, prepared, Fx.anchor, false, RecordingSigner(SignOutcome.Cancelled))
        assertEquals(StepResult.Cancelled, r)
        assertTrue(api.submitCalls.isEmpty())
        assertTrue(codec.verifyCalls.isEmpty())
    }

    @Test
    fun signatureFailureSurfacesErrorAndSubmitsNothing() = runBlocking {
        val api = FakeApi()
        val r = ApprovalFlow(api, FakeCodec(), clock, DebugGates(true))
            .approve(Fx.enrollment, prepared, Fx.anchor, false, RecordingSigner(SignOutcome.Failed("keystore refused")))
        assertTrue(r is StepResult.Failed)
        assertTrue((r as StepResult.Failed).reason.contains("Signing failed"))
        assertTrue(api.submitCalls.isEmpty())
    }

    @Test
    fun missingTrustAnchorFailsClosedBeforeThePrompt() = runBlocking {
        val api = FakeApi()
        val signer = RecordingSigner(SIGNED)
        val r = ApprovalFlow(api, FakeCodec(), clock, DebugGates(true))
            .approve(Fx.enrollment, prepared, null, false, signer)
        assertTrue(r is StepResult.Failed)
        assertTrue(signer.inputs.isEmpty())
        assertTrue(api.submitCalls.isEmpty())
    }

    @Test
    fun signsSigningInputAndPresentsOnlyTheVerifiedPayload() = runBlocking {
        val api = FakeApi()
        val codec = FakeCodec(verifyResult = Fx.verified(outcome = "step_up_required", profile = "strict"))
        val signer = RecordingSigner(SIGNED)
        val p = prepared
        val r = ApprovalFlow(api, codec, clock, DebugGates(true))
            .approve(Fx.enrollment, p, Fx.anchor, false, signer)
        val expectedInput = CeremonyInputs.signingInput(p.transcriptDigest, CeremonyRules.deviceState(Fx.enrollment, false))
        assertArrayEquals(expectedInput, signer.inputs.single())

        val (token, body) = api.submitCalls.single()
        assertEquals("device-token-fixture", token)
        assertEquals("unverified", body.device_state.trust_tier_at_enroll)
        assertEquals(Encoding.b64(SIGNED.signatureDer), body.signature_der_b64)

        val (jws, ctx) = codec.verifyCalls.single()
        assertEquals(api.jws, jws)
        assertEquals(Fx.anchor, ctx.anchor)

        val out = (r as StepResult.Done).value
        assertEquals("step_up_required", out.outcome)
        assertEquals("Step-up required", out.outcomeLabel)
        assertEquals("assertion-from-verified-payload", out.assertionId)
        assertEquals("strict", out.profile)
        assertEquals("unverified", out.hardwareAssurance)
        assertEquals("device-gated, not independently verified", out.userVerification)
        assertFalse(out.localApproval.startsWith("Biometric"))
    }

    @Test
    fun verificationFailureShowsNoOutcome() = runBlocking {
        val r = ApprovalFlow(FakeApi(), FakeCodec(verifyError = IllegalStateException("wrong kid")), clock, DebugGates(true))
            .approve(Fx.enrollment, prepared, Fx.anchor, false, RecordingSigner(SIGNED))
        assertTrue(r is StepResult.Failed)
    }

    @Test
    fun releaseGatesNeverSignARootedClaim() = runBlocking {
        val api = FakeApi()
        val signer = RecordingSigner(SIGNED)
        val p = prepared
        ApprovalFlow(api, FakeCodec(), clock, DebugGates(false))
            .approve(Fx.enrollment, p, Fx.anchor, requestedRooted = true, signer = signer)
        assertFalse(api.submitCalls.single().second.device_state.rooted_jailbroken_flag)
        val unrooted = CeremonyInputs.signingInput(p.transcriptDigest, CeremonyRules.deviceState(Fx.enrollment, false))
        assertArrayEquals(unrooted, signer.inputs.single())
    }

    @Test
    fun debugGatesSignTheRequestedRootedClaim() = runBlocking {
        val api = FakeApi()
        ApprovalFlow(api, FakeCodec(), clock, DebugGates(true))
            .approve(Fx.enrollment, prepared, Fx.anchor, requestedRooted = true, signer = RecordingSigner(SIGNED))
        assertTrue(api.submitCalls.single().second.device_state.rooted_jailbroken_flag)
    }

    @Test
    fun loadNextRejectsForeignChallenge() = runBlocking {
        val codec = FakeCodec(decodedValue = Fx.decoded(device = ByteArray(16) { 0x09 }))
        val r = ApprovalFlow(FakeApi(), codec, clock, DebugGates(true)).loadNext(Fx.enrollment)
        assertTrue(r is StepResult.Failed)
    }

    @Test
    fun loadNextReturnsNullWhenNothingPending() = runBlocking {
        val api = FakeApi().apply { pending = emptyList() }
        val r = ApprovalFlow(api, FakeCodec(), clock, DebugGates(true)).loadNext(Fx.enrollment)
        assertEquals(StepResult.Done(null), r)
    }

    // ---- enrollment ----------------------------------------------------------------

    private val code = "dGhpcy1pcy1hLXRlc3QtZW5yb2xsbWVudC1jb2RlLTEyMw"

    @Test
    fun enrollmentSignsPopAndStoresServerValues() = runBlocking {
        val api = FakeApi()
        val store = MemoryStore()
        val keys = FakeKeys()
        val signer = RecordingSigner(SIGNED)
        val r = EnrollmentFlow(api, store, DebugGates(false), AppIdentity("0.1.0", "77".repeat(32)))
            .enroll(code, Fx.enrollment.userIdHex, keys, signer)
        val expectedPop = CeremonyInputs.enrollmentPopInput(
            CeremonyInputs.enrollmentCodeHash(code), Fx.USER, keys.pk,
        )
        assertArrayEquals(expectedPop, signer.inputs.single())
        val req = api.enrollCalls.single()
        assertEquals(code, req.enrollment_code)
        assertEquals(Encoding.b64(keys.pk), req.public_key_b64)
        assertEquals(Encoding.b64(SIGNED.signatureDer), req.pop_signature_der_b64)
        assertTrue(r is StepResult.Done)
        assertEquals("issued-device-token", store.saved!!.deviceToken)
        assertEquals("unverified", store.saved!!.trustTierAtEnroll)
        assertEquals(Encoding.hex(Fx.DEVICE), store.saved!!.deviceIdHex)
    }

    @Test
    fun enrollmentCancellationSendsNothingAndDeletesKey() = runBlocking {
        val api = FakeApi()
        val store = MemoryStore()
        val keys = FakeKeys()
        val r = EnrollmentFlow(api, store, DebugGates(true), AppIdentity("0.1.0", "77".repeat(32)))
            .enroll(code, Fx.enrollment.userIdHex, keys, RecordingSigner(SignOutcome.Cancelled))
        assertEquals(StepResult.Cancelled, r)
        assertTrue(api.enrollCalls.isEmpty())
        assertEquals(null, store.saved)
        assertEquals(1, keys.deleted)
    }

    @Test
    fun enrollmentSignatureFailureSendsNothing() = runBlocking {
        val api = FakeApi()
        val r = EnrollmentFlow(api, MemoryStore(), DebugGates(true), AppIdentity("0.1.0", "77".repeat(32)))
            .enroll(code, Fx.enrollment.userIdHex, FakeKeys(), RecordingSigner(SignOutcome.Failed("no key")))
        assertTrue(r is StepResult.Failed)
        assertTrue(api.enrollCalls.isEmpty())
    }

    @Test
    fun enrollmentRejectsImplausibleCodeBeforeCreatingAKey() = runBlocking {
        val signer = RecordingSigner(SIGNED)
        val r = EnrollmentFlow(FakeApi(), MemoryStore(), DebugGates(true), AppIdentity("0.1.0", "77".repeat(32)))
            .enroll("short", Fx.enrollment.userIdHex, FakeKeys(), signer)
        assertTrue(r is StepResult.Failed)
        assertTrue(signer.inputs.isEmpty())
    }

    // ---- revocation ----------------------------------------------------------------

    @Test
    fun revocationSignsDeviceRevokeInput() = runBlocking {
        val api = FakeApi()
        val store = MemoryStore()
        val keys = FakeKeys()
        val signer = RecordingSigner(SIGNED)
        val r = RevocationFlow(api, store, clock).revoke(Fx.enrollment, keys, signer)
        assertArrayEquals(CeremonyInputs.deviceRevokeInput(Fx.DEVICE, Fx.NOW), signer.inputs.single())
        val (token, body) = api.revokeCalls.single()
        assertEquals("device-token-fixture", token)
        assertEquals(Fx.NOW, body.issued_at_ms)
        assertEquals(StepResult.Done(Fx.NOW + 5), r)
        assertEquals(Fx.NOW + 5, store.revokedAt)
        assertEquals(1, keys.deleted)
    }

    @Test
    fun revocationCancellationSendsNothing() = runBlocking {
        val api = FakeApi()
        val store = MemoryStore()
        val r = RevocationFlow(api, store, clock).revoke(Fx.enrollment, FakeKeys(), RecordingSigner(SignOutcome.Cancelled))
        assertEquals(StepResult.Cancelled, r)
        assertTrue(api.revokeCalls.isEmpty())
        assertEquals(null, store.revokedAt)
    }
}
