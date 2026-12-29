package io.github.viperboss.nknguard.ui

import io.github.viperboss.nknguard.ui.Text.PrimaryAction
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class PrimaryActionTest {
    @Test fun localRoutesAndPendingChangesUseAppliedStatus() {
        val state = JSONObject("""{"connected":true,"local_subnets":["192.168.0.0/24"],"tunnel_subnets":["172.16.1.0/24"]}""")
        assertEquals("本地优先 1  ·  隧道 1", Text.routeSummary(state))
        assertEquals("子网已保存，下次连接生效", Text.routeSummary(state.put("route_change_pending", true)))
        assertEquals("", Text.routeSummary(state.put("connected", false)))
    }

    @Test fun waitingDoesNotUseCachedNasAddressAsProof() {
        val state = JSONObject("""{"connected":true,"phase":"waiting","nas_virtual_ip":"10.88.1.1","connection_step":"nas"}""")
        assertEquals("等待 NAS 回应", Text.phaseTitle(state))
        assertFalse(Text.isOnline(state.put("phase", "relay")))
        assertEquals(true, Text.isOnline(state.put("handshake_fresh", true)))
        assertEquals("1.5 秒", Text.elapsed(1500))
        assertEquals("1 分 2 秒", Text.elapsed(62000))
    }

    @Test fun unreadableCredentialsOfferRetryEvenWhenTheProfileIsKnown() {
        val stopped = io.github.viperboss.nknguard.core.StatusRecovery.credentialsUnavailable("unavailable")
        assertEquals(PrimaryAction.RetryCredentials, Text.primaryAction(stopped, true, null))
        assertFalse(stopped.has("paired"))
        assertFalse(stopped.getBoolean("connected"))
    }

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
