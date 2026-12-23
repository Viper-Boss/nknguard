package io.github.viperboss.nknguard.ui

import io.github.viperboss.nknguard.ui.Text.PrimaryAction
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class PrimaryActionTest {
    @Test fun knownNasWithoutReadableCredentialsOffersPairing() {
        val unpaired = JSONObject().put("paired", false).put("phase", "not_paired")
        assertEquals(PrimaryAction.PairAgain, Text.primaryAction(unpaired, true, null))
        assertEquals(PrimaryAction.Pair, Text.primaryAction(unpaired, false, null))
        assertEquals(
            PrimaryAction.PairAgain,
            Text.primaryAction(JSONObject().put("paired", true).put("phase", "revoked"), true, null),
        )
    }

    @Test fun connectionAndApprovalUseDifferentActions() {
        val valid = JSONObject().put("paired", true)
        assertEquals(PrimaryAction.Connect, Text.primaryAction(valid, true, null))
        assertEquals(PrimaryAction.Disconnect, Text.primaryAction(valid.put("connected", true), true, null))
        assertFalse(Text.primaryAction(JSONObject(), true, null).actionable)
        assertEquals(PrimaryAction.WaitingForApproval, Text.primaryAction(JSONObject().put("paired", false), true, "waiting"))
        assertEquals(PrimaryAction.Restart, Text.primaryAction(JSONObject().put("phase", "core_unavailable"), true, null))
    }
}
