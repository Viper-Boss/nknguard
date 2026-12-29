package io.github.viperboss.nknguard.vpn

import io.github.viperboss.nknguard.core.NasRegistry
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class AutomaticPolicyTest {
    private val home = NasRegistry.Entry("legacy", "家庭", "demo-home")
    private val office = NasRegistry.Entry("7a1293e2-003b-4cfa-82aa-ae5e9603c3cc", "办公室", "demo-office")
    private fun info(id: String = home.nasId) = JSONObject()
        .put("device_id", "demo-phone").put("paired", true).put("revoked", false)
        .put("profile", JSONObject().put("nas_id", id).put("paired_at", "2026-12-01T10:00:00Z"))

    private fun status(id: String = home.nasId) = JSONObject()
        .put("nas_id", id).put("paired", true).put("revoked", false).put("phase", "idle")

    private fun recovery() = status().put("connected", true).put("connection_phase", "reconnecting")
        .put("recovery_remaining_seconds", 45)

    @Test fun optInSurvivesRestartAndRenameButNotAnotherNasOrPairing() {
        val saved = requireNotNull(AutomaticPolicy.target(home, info(), status()))
        assertTrue(AutomaticPolicy.matchesSlot(saved, home))
        assertFalse(saved.contains(home.nasId))
        assertFalse(saved.contains("demo-phone"))
        assertEquals(saved, AutomaticPolicy.target(home.copy(name = "家"), info(), status()))
        assertNotEquals(saved, AutomaticPolicy.target(office, info(office.nasId), status(office.nasId)))
        assertNotEquals(saved, AutomaticPolicy.target(home, info().put("device_id", "another-device"), status()))
        val renewed = info()
        renewed.getJSONObject("profile").put("paired_at", "2026-12-12T10:00:00Z")
        assertNotEquals(saved, AutomaticPolicy.target(home, renewed, status()))
        assertFalse(AutomaticPolicy.matchesSlot(saved, office))
        assertFalse(AutomaticPolicy.matchesSlot(saved, home.copy(nasId = "")))
        assertFalse(AutomaticPolicy.matchesSlot("legacy:", home))
    }

    @Test fun publicMetadataAndStaleCoreStateCannotProvePairing() {
        assertNull(AutomaticPolicy.target(home, JSONObject(), status()))
        assertNull(AutomaticPolicy.target(home, info().put("paired", false), status()))
        assertNull(AutomaticPolicy.target(home, info().put("revoked", true), status()))
        assertNull(AutomaticPolicy.target(home, info(), status().put("paired", false)))
        assertNull(AutomaticPolicy.target(home, info(), status().put("revoked", true)))
        assertNull(AutomaticPolicy.target(home, info(office.nasId), status()))
        assertNull(AutomaticPolicy.target(home, info(), status(office.nasId)))
        for (phase in listOf("core_unavailable", "credentials_unavailable", "revoked", "not_paired")) {
            assertNull(AutomaticPolicy.target(home, info(), status().put("phase", phase)))
        }
    }

    @Test fun manualDisconnectOrSwitchCancelsAnAlreadyQueuedIntent() {
        val saved = AutomaticPolicy.target(home, info(), status())
        assertTrue(AutomaticPolicy.allowed(saved, saved, saved, false))
        assertFalse(AutomaticPolicy.allowed(saved, null, saved, false))
        assertFalse(AutomaticPolicy.allowed(saved, saved, saved, true))
        assertFalse(AutomaticPolicy.allowed(saved, saved, null, false))
        assertFalse(AutomaticPolicy.allowed(saved, "other-pairing", saved, false))
        assertFalse(AutomaticPolicy.allowed(saved, saved, "other-pairing", false))
        assertFalse(AutomaticPolicy.allowed(null, null, null, false))
    }

    @Test fun doNotPrepareOverAnotherVpnOrBeforeUnlock() {
        assertNotNull(AutomaticPolicy.obstacle(false, false) { error("prepared before unlock") })
        assertNotNull(AutomaticPolicy.obstacle(true, true) { error("competing VPN") })
        assertNotNull(AutomaticPolicy.obstacle(true, false) { false })
        assertNull(AutomaticPolicy.obstacle(true, false) { true })
    }

    @Test fun bootAndLauncherShareOneAttemptAndCannotLoop() {
        val gate = AutomaticAttempt()
        assertFalse(gate.take(enabled = false, busy = false, connected = false))
        assertFalse(gate.take(enabled = true, busy = true, connected = false))
        assertFalse(gate.take(enabled = true, busy = false, connected = true))
        val workers = Executors.newFixedThreadPool(2)
        try {
            val ready = CountDownLatch(1)
            val requests = List(2) {
                workers.submit<Boolean> {
                    ready.await(5, TimeUnit.SECONDS)
                    gate.take(enabled = true, busy = false, connected = false)
                }
            }
            ready.countDown()
            assertEquals(1, requests.count { it.get(5, TimeUnit.SECONDS) })
            repeat(10) { assertFalse(gate.take(enabled = true, busy = false, connected = false)) }
        } finally { workers.shutdownNow() }
    }

    @Test fun wakeCannotReviveAClosedSessionOrProbeHealthyPaths() {
        val retry = WakeRetry()
        for (state in listOf(
            recovery().put("connected", false),
            recovery().put("revoked", true),
            recovery().put("recovery_remaining_seconds", 0),
            recovery().put("direct_attempting", true),
            recovery().put("connection_phase", "connected"),
            recovery().put("connection_phase", "disconnected"),
            JSONObject(),
        )) assertFalse(retry.take(2_000, state))
        assertTrue(retry.take(2_000, recovery()))
        assertFalse(retry.take(2_100, recovery()))
        assertFalse(retry.take(16_999, recovery()))
        assertTrue(retry.take(17_000, recovery()))
        assertFalse(retry.take(42_000, recovery().put("recovery_remaining_seconds", 0)))
    }
}
