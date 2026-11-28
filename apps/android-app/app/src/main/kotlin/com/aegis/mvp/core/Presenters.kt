package com.aegis.mvp.core

/** What the approval screen shows before signing. Built only from the decoded record. */
data class IntentPresentation(
    val title: String,
    val body: String,
    val intentType: String,
    val amount: String?,
    val currency: String?,
    val party: String?,
    val expiresAtMs: Long,
)

object IntentPresenter {
    private val DECIMALS = mapOf("USD" to 2, "EUR" to 2, "GBP" to 2, "JPY" to 0)

    fun present(prepared: PreparedChallenge): IntentPresentation {
        val d = prepared.decoded
        return IntentPresentation(
            title = d.displayTitle,
            body = d.displayBody,
            intentType = d.intentType,
            amount = d.amount?.let { formatAmount(it) },
            currency = d.amount?.currency,
            party = d.party,
            expiresAtMs = d.expiresAtMs,
        )
    }

    /** Formats minor units with the currency's decimals, for example 2500 USD as "25.00". */
    fun formatAmount(m: Money): String {
        val decimals = DECIMALS[m.currency] ?: return "${m.minorUnits} minor units"
        if (decimals == 0) return m.minorUnits.toString()
        val divisor = Math.pow(10.0, decimals.toDouble()).toLong()
        val whole = m.minorUnits / divisor
        val frac = (m.minorUnits % divisor).toString().padStart(decimals, '0')
        return "$whole.$frac"
    }
}

/**
 * How the outcome headline is styled. Only a verified outcome under the strict profile is
 * shown as SUCCESS. A demonstration profile result never uses success styling.
 */
enum class HeadlineTone { SUCCESS, DEMO, WARNING, ERROR }

/** What the outcome screen shows. Built only from a [VerifiedAssertion]. */
data class OutcomePresentation(
    val outcome: String,
    val outcomeLabel: String,
    val headlineTone: HeadlineTone,
    /** Non-null whenever the verified payload's profile is the demonstration profile. */
    val demoBanner: String?,
    val reason: String,
    val hardwareAssurance: String,
    val userVerification: String,
    val profile: String,
    val claimedState: String,
    val localApproval: String,
    val assertionId: String,
)

object OutcomePresenter {

    const val DEMO_PROFILE = "portfolio-demo-v1"

    /** Banner text shown at the top of the outcome card, or null when not a demo result. */
    fun demoBanner(v: VerifiedAssertion): String? {
        if (v.assuranceProfile != DEMO_PROFILE) return null
        return if (v.outcome == "verified") {
            "DEMONSTRATION PROFILE: verified here is a demonstration result. Hardware not verified."
        } else {
            "DEMONSTRATION PROFILE: this is a demonstration result. Hardware not verified."
        }
    }

    fun headlineTone(v: VerifiedAssertion): HeadlineTone = when (v.outcome) {
        "verified" -> if (v.assuranceProfile == "strict") HeadlineTone.SUCCESS else HeadlineTone.DEMO
        "step_up_required" -> HeadlineTone.WARNING
        else -> HeadlineTone.ERROR
    }

    fun present(v: VerifiedAssertion, localMethod: LocalAuthMethod): OutcomePresentation =
        OutcomePresentation(
            outcome = v.outcome,
            outcomeLabel = when (v.outcome) {
                "verified" -> "Verified"
                "step_up_required" -> "Step-up required"
                "denied" -> "Denied"
                else -> "Unrecognized outcome (${v.outcome})"
            },
            headlineTone = headlineTone(v),
            demoBanner = demoBanner(v),
            reason = v.outcomeReason,
            hardwareAssurance = when (v.assuranceHardware) {
                "unverified" -> "unverified"
                else -> "${v.assuranceHardware} (not expected in this edition)"
            },
            userVerification = when (v.assuranceUserVerification) {
                "os_gated_unverified" -> "device-gated, not independently verified"
                else -> "${v.assuranceUserVerification} (not expected in this edition)"
            },
            profile = when (v.assuranceProfile) {
                "strict" -> "strict"
                "portfolio-demo-v1" -> "portfolio-demo-v1 (demo profile, hardware not verified)"
                else -> "${v.assuranceProfile} (unrecognized)"
            },
            claimedState = "Self-reported by this device, not verified: os tier ${v.selfReportedOsTier}, " +
                "key reported in secure hardware ${if (v.selfReportedSecureHardwareKey) "yes" else "no"} " +
                "(local Keystore report, not platform attestation), " +
                "rooted flag ${if (v.selfReportedRooted) "set" else "not set"}, app ${v.claimedAppVersion}",
            localApproval = localApprovalLabel(localMethod),
            assertionId = v.assertionId,
        )

    /**
     * Local label for how the OS prompt was satisfied. A device-credential unlock is never
     * described as biometric, and nothing here is claimed as server-verified.
     */
    fun localApprovalLabel(method: LocalAuthMethod): String = when (method) {
        LocalAuthMethod.BIOMETRIC -> "Biometric, as reported locally by the OS prompt (not verified by the server)"
        LocalAuthMethod.DEVICE_CREDENTIAL -> "Device credential (PIN, pattern or password), not biometric"
        LocalAuthMethod.UNKNOWN -> "OS prompt, method not reported"
    }
}
