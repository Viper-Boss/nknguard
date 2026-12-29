package io.github.viperboss.nknguard.vpn

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.UserManager
import io.github.viperboss.nknguard.NkgApp

/** Opt-in belongs to one pairing. No scheduled jobs, polls or wake locks. */
internal class AutomaticConnection(private val app: NkgApp) {
    private val prefs = app.getSharedPreferences("vpn-auto", Context.MODE_PRIVATE)
    private var attempt = AutomaticAttempt()

    val ticket: String? get() = prefs.getString("target", null)
    val enabled: Boolean get() = ticket != null
    val notice: String get() = prefs.getString("notice", "").orEmpty()

    fun currentTarget(): String? =
        AutomaticPolicy.target(app.nasRegistry.active(), app.info, app.status)

    fun valid(request: String): Boolean =
        AutomaticPolicy.allowed(request, ticket, currentTarget(), app.profileBusy)

    @Synchronized fun enable(expected: String): String? {
        if (app.profileBusy || expected != currentTarget()) return "所选 NAS 或配对已变化，请重新确认。"
        val connected = app.status.optBoolean("connected")
        if (!connected) obstacle()?.let { return it }
        if (!setBootReceiver(true)) return "系统未允许开机启动，请检查应用的自启动权限。"
        prefs.edit().putString("target", expected).remove("notice").apply()
        attempt = AutomaticAttempt()
        if (!connected) request()
        return null
    }

    @Synchronized fun disable() {
        if (!enabled) return
        // Clear the grant first. Even a delayed service intent or an OEM that
        // refuses to disable the receiver then fails the launch checks.
        prefs.edit().clear().apply()
        setBootReceiver(false)
    }

    private fun setBootReceiver(enabled: Boolean): Boolean = try {
        app.packageManager.setComponentEnabledSetting(
            ComponentName(app, BootReceiver::class.java),
            if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
            PackageManager.DONT_KILL_APP,
        )
        true
    } catch (_: RuntimeException) { false }

    /** Called from BOOT_COMPLETED or the launcher, never from onResume. */
    @Synchronized fun request() {
        val wanted = ticket ?: return
        if (!AutomaticPolicy.matchesSlot(wanted, app.nasRegistry.active())) {
            disable()
            return
        }
        if (!attempt.take(enabled, app.profileBusy, app.status.optBoolean("connected"))) return
        obstacle()?.let { note(it); return }
        try {
            NkgVpnService.autoConnect(app, wanted)
            note("")
        } catch (_: RuntimeException) {
            note(START_BLOCKED)
        }
    }

    // This is also checked on the VPN worker before establish. Do not present
    // consent UI or ask Android to prepare our VPN over another active one.
    @Suppress("DEPRECATION")
    fun obstacle(): String? {
        return try {
            val manager = app.getSystemService(ConnectivityManager::class.java) ?: return START_BLOCKED
            AutomaticPolicy.obstacle(
                unlocked = app.getSystemService(UserManager::class.java)?.isUserUnlocked == true,
                otherVpn = manager.allNetworks.any { network ->
                    manager.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                },
            ) { VpnService.prepare(app) == null }
        } catch (_: RuntimeException) { START_BLOCKED }
    }

    @Synchronized fun note(message: String) {
        if (enabled && notice != message) prefs.edit().putString("notice", message).apply()
    }

    companion object {
        const val START_BLOCKED = "系统限制了自动启动，请检查自启动与后台运行权限，或手动连接。"
        const val FAILED = "本次尝试已停止，可手动连接。"
    }
}

/** Disabled in the manifest until the owner explicitly enables it. The normal
 * boot broadcast arrives after the first unlock, never during Direct Boot. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            (context.applicationContext as NkgApp).automatic.request()
        }
    }
}
