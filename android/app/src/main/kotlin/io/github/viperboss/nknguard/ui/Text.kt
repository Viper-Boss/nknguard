package io.github.viperboss.nknguard.ui

import org.json.JSONObject
import java.util.Locale

/** User-facing wording and formatting, in one place. */
object Text {
    const val notificationConnecting = "正在连接 NAS…"

    enum class PrimaryAction(val label: String, val actionable: Boolean = true) {
        Starting("正在启动…", false),
        Connect("连接"),
        Disconnect("断开"),
        Restart("重试启动"),
        RetryCredentials("重试读取凭据"),
        Pair("配对 NAS"),
        PairAgain("重新配对"),
        WaitingForApproval("等待配对完成", false),
    }

    fun primaryAction(status: JSONObject, knownNas: Boolean, pairingStage: String?): PrimaryAction {
        val phase = status.optString("phase")
        val revoked = status.optBoolean("revoked") || phase == "revoked"
        return when {
            status.optBoolean("connected") -> PrimaryAction.Disconnect
            phase == "credentials_unavailable" -> PrimaryAction.RetryCredentials
            phase == "core_unavailable" -> PrimaryAction.Restart
            pairingStage == "connecting" || pairingStage == "waiting" -> PrimaryAction.WaitingForApproval
            !status.has("paired") -> PrimaryAction.Starting
            status.optBoolean("paired") && !revoked -> PrimaryAction.Connect
            knownNas || revoked -> PrimaryAction.PairAgain
            else -> PrimaryAction.Pair
        }
    }

    fun phaseTitle(status: JSONObject): String = when (status.optString("phase")) {
        "not_paired" -> "未配对"
        "idle" -> "未连接"
        "core_unavailable" -> "连接已停止"
        "credentials_unavailable" -> "配对凭据暂不可用"
        "connecting" -> "正在建立 VPN…"
        "reconnecting" -> "正在恢复连接 · ${status.optLong("recovery_remaining_seconds")} 秒"
        "connecting_nkn" -> "正在连接 NKN 网络…"
        "waiting" -> when {
            status.optString("connection_step") == "nas" -> "等待 NAS 回应"
            status.optString("connection_step") == "endpoint" -> "正在选择可用地址"
            status.optString("connection_step") == "relay_handshake" -> "正在验证中继隧道"
            status.optString("connection_step") == "handshake" -> "等待 WireGuard 握手"
            status.optBoolean("direct_attempting") -> "正在验证直连…"
            status.optBoolean("relay_ready") -> "正在验证中继隧道…"
            status.optString("nas_virtual_ip").isEmpty() -> "正在获取 NAS 连接信息…"
            else -> "正在建立 NAS 连接…"
        }
        "direct" -> "已连接 · 直连"
        "relay" -> "已连接 · NKN 中继"
        "revoked" -> "授权已失效"
        "error" -> if (status.optString("connection_phase") == "disconnected") "连接已停止" else "出错"
        else -> status.optString("phase", "未知")
    }

    fun phaseHint(status: JSONObject): String = status.optString("connection_hint").ifBlank { fallbackHint(status) }

    private fun fallbackHint(status: JSONObject): String = when (status.optString("phase")) {
        "reconnecting" -> "直连与中继正在自动重试；恢复后继续使用，超时后停止。配对信息会保留。"
        "not_paired" -> "在 NAS 面板“配对与授权”中生成二维码，然后扫码或粘贴配对内容。"
        "idle" -> if (status.optBoolean("revoked")) "NAS 已撤销本机授权，请重新配对。" else "点击“连接”后才会启动 VPN。"
        "core_unavailable" -> "核心暂时无法响应，点击按钮恢复。已有配对信息会保留。"
        "credentials_unavailable" -> "请先解锁手机并重试。若系统密钥已丢失，可保留旧文件后重新配对。"
        "connecting", "connecting_nkn" -> "VPN 只接管 NAS 覆盖网络地址，普通上网不受影响。"
        "waiting" -> if (status.optString("nas_virtual_ip").isEmpty()) "NKN 已连接，正在获取 NAS 的连接信息。" else "正在验证 NAS 隧道；直连与备用中继同时准备，握手成功后才显示已连接。"
        "direct" -> "WireGuard 与 NAS 直接握手成功，流量不经过第三方。"
        "relay" -> "WireGuard 密文经 NKN 会话转发；恢复直连后会自动切回。"
        "revoked" -> "NAS 主人已撤销本机授权。本机不会再尝试连接，请解除配对后重新扫码。"
        else -> ""
    }

    fun isOnline(status: JSONObject) = status.optBoolean("handshake_fresh") &&
        status.optBoolean("connected") && status.optString("phase") in setOf("direct", "relay")

    fun elapsed(ms: Long): String = when {
        ms < 0 -> "尚无握手"
        ms < 100 -> "不到 0.1 秒"
        ms < 60_000 -> String.format(Locale.ROOT, "%.1f 秒", ms / 1000.0)
        else -> "${ms / 60_000} 分 ${ms / 1000 % 60} 秒"
    }

    fun routeSummary(status: JSONObject): String {
        val local = status.optJSONArray("local_subnets")?.length() ?: 0
        val remote = status.optJSONArray("tunnel_subnets")?.length() ?: 0
        val saved = status.optJSONArray("subnet_routes")?.length() ?: 0
        val offered = status.optJSONObject("subnet_offer")?.optJSONArray("routes")?.length()
        if (!status.optBoolean("connected")) return if (saved == 0) "" else "已保存 $saved 个子网"
        if (status.optBoolean("route_change_pending")) return "子网已保存，下次连接生效"
        if (remote + local == 0) return if ((offered ?: 0) > 0) "NAS 已授权 $offered 个子网，点按选择" else ""
        if (offered == 0) return "NAS 本次未授权子网，请核对配置"
        return "本地优先 $local  ·  隧道 $remote"
    }

    fun notificationDetail(status: JSONObject): String = buildString {
        status.optString("nas_virtual_ip").takeIf { it.isNotEmpty() }?.let { append("NAS $it · ") }
        append("↓ ").append(bytes(status.optLong("rx_bytes"))).append("  ↑ ").append(bytes(status.optLong("tx_bytes")))
    }

    fun path(status: JSONObject): String = when (status.optString("path")) {
        "direct-wg" -> "WireGuard 直连"
        "nkn-relay" -> "NKN 中继（WireGuard 密文）"
        else -> "无"
    }

    fun bytes(value: Long): String {
        if (value < 1024) return "$value B"
        val units = listOf("KB", "MB", "GB", "TB")
        var scaled = value.toDouble() / 1024
        var index = 0
        while (scaled >= 1024 && index < units.lastIndex) {
            scaled /= 1024
            index++
        }
        return String.format(Locale.ROOT, "%.1f %s", scaled, units[index])
    }

    fun handshake(status: JSONObject): String {
        val at = status.optLong("last_handshake_unix")
        if (at <= 0) return "尚未握手"
        val seconds = (System.currentTimeMillis() / 1000 - at).coerceAtLeast(0)
        val age = when {
            seconds < 60 -> "$seconds 秒前"
            seconds < 3600 -> "${seconds / 60} 分钟前"
            else -> "${seconds / 3600} 小时前"
        }
        return if (status.optBoolean("handshake_fresh")) age else "$age（已过期）"
    }

    fun code(code: String): String = if (code.length == 6) code.substring(0, 3) + " " + code.substring(3) else code
}
