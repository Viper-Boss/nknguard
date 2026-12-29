package io.github.viperboss.nknguard.vpn

import io.github.viperboss.nknguard.core.NasRegistry
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64

/** Only a specific, verified pairing may authorize an unattended connection.
 * Never treat a remembered NAS name or address alone as proof of pairing. */
internal object AutomaticPolicy {
    fun target(entry: NasRegistry.Entry, info: JSONObject, status: JSONObject): String? {
        val profile = info.optJSONObject("profile") ?: return null
        val phone = info.optString("device_id")
        val approved = profile.optString("paired_at")
        if (entry.nasId.isBlank() || phone.isBlank() || approved.isBlank() ||
            !info.optBoolean("paired") || info.optBoolean("revoked") ||
            !status.optBoolean("paired") || status.optBoolean("revoked") ||
            status.optString("phase") in setOf("core_unavailable", "credentials_unavailable", "revoked", "not_paired") ||
            entry.nasId != status.optString("nas_id") || entry.nasId != profile.optString("nas_id")) return null
        // Keep only the local slot and an opaque fingerprint in preferences.
        val binding = listOf(entry.id, entry.nasId, phone, approved).joinToString("\u0000")
        val digest = MessageDigest.getInstance("SHA-256").digest(binding.toByteArray())
        return entry.id + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    fun matchesSlot(ticket: String, entry: NasRegistry.Entry): Boolean =
        entry.nasId.isNotBlank() && ticket.substringBefore(':') == entry.id &&
            ticket.substringAfter(':', "").matches(Regex("[A-Za-z0-9_-]{43}"))

    fun allowed(ticket: String?, saved: String?, current: String?, busy: Boolean): Boolean =
        !busy && !ticket.isNullOrBlank() && ticket == saved && ticket == current

    // Android may change the prepared VPN when calling prepare(). Check
    // whether another VPN is running before even consulting that API.
    fun obstacle(unlocked: Boolean, otherVpn: Boolean, prepared: () -> Boolean): String? = when {
        !unlocked -> "请先解锁手机，再手动连接。"
        otherVpn -> "已有其他 VPN 在运行，本次不自动连接。"
        !prepared() -> "请先点按「连接」，在系统中允许 NKNGuard 使用 VPN。"
        else -> null
    }
}

/** The boot broadcast and launcher may race. Do not re-arm on ordinary
 * foreground/background transitions, errors, timeouts or service restarts. */
internal class AutomaticAttempt {
    private var attempted = false

    @Synchronized fun take(enabled: Boolean, busy: Boolean, connected: Boolean): Boolean {
        if (!enabled || attempted || busy || connected) return false
        attempted = true
        return true
    }
}

/** A screen wake or Doze exit may occur without a network callback. Refresh
 * stale paths only inside the core's existing bounded recovery window. */
internal class WakeRetry {
    private var last: Long? = null

    fun take(nowMs: Long, status: JSONObject): Boolean {
        if (!status.optBoolean("connected") || status.optBoolean("revoked") ||
            status.optString("connection_phase") != "reconnecting" ||
            status.optLong("recovery_remaining_seconds") <= 0 ||
            status.optBoolean("direct_attempting")) return false
        if (last?.let { nowMs - it < 15_000L } == true) return false
        last = nowMs
        return true
    }
}
