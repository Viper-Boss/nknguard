package io.github.viperboss.nknguard.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import io.github.viperboss.nknguard.NkgApp
import io.github.viperboss.nknguard.R
import io.github.viperboss.nknguard.core.CoreException
import io.github.viperboss.nknguard.core.NetworkInfo
import io.github.viperboss.nknguard.ui.MainActivity
import io.github.viperboss.nknguard.ui.Text
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.concurrent.Executors

/**
 * A bounded user-selected VPN session. Automatic starts require a saved
 * opt-in for the exact same pairing and an existing system VPN grant.
 *
 * Routing: the interface carries the selected NAS and explicit private
 * subnets only. Local on-link networks stay local. No DNS is installed. The app
 * itself is excluded from the VPN, which keeps the core's NKN connections and
 * WireGuard's own UDP packets on the real network — the same guarantee
 * VpnService.protect() gives, but for every socket the core's libraries open.
 *
 * The TUN file descriptor is handed to the core and this service closes its own
 * copy, so the core holds the only one: if the core dies, the kernel removes the
 * interface immediately rather than leaving a dead VPN behind.
 */
class NkgVpnService : VpnService(), NkgApp.Listener {
    private val app get() = application as NkgApp
    private val executor = Executors.newSingleThreadExecutor { Thread(it, "nkg-vpn").apply { isDaemon = true } }
    @Volatile private var connected = false
    @Volatile private var starting = false
    @Volatile private var stopping = false
    private var sessionGeneration: Long = -1
    private var sessionCore: io.github.viperboss.nknguard.core.CoreProcess? = null
    @Volatile private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var wakeReceiver: BroadcastReceiver? = null
    @Volatile private var wakePending = false
    private val wakeRetry = WakeRetry()
    private val main = Handler(Looper.getMainLooper())
    private var prepared: JSONObject? = null
    private var installedRoutes: List<String> = emptyList()
    private var sessionToken = ""

    override fun onCreate() {
        super.onCreate()
        app.addListener(this)
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SELECT, ACTION_ADD_PAIR, ACTION_REMOVE -> {
                val operation = requireNotNull(intent)
                app.profileBusy = true
                stopping = true
                executor.execute {
                    try {
                        if (!disconnect()) throw IllegalStateException("旧连接未能断开，已取消切换")
                        when (operation.action) {
                            ACTION_SELECT -> app.selectNas(operation.getStringExtra("profile") ?: error("缺少 NAS"))
                            ACTION_REMOVE -> app.removeNas(operation.getStringExtra("profile") ?: error("缺少 NAS"))
                            ACTION_ADD_PAIR -> app.addAndPair(operation.getStringExtra("uri") ?: error("缺少二维码"), operation.getStringExtra("name") ?: app.defaultDeviceName)
                        }
                    } catch (error: Exception) { reportProblem(error.message ?: "切换失败") }
                    finally { app.profileBusy = false; stopping = false; runCatching { app.refreshStatus() } }
                }
            }
            ACTION_DISCONNECT -> {
                stopping = true
                app.automatic.disable()
                executor.execute {
                    if (disconnect()) stopSelf()
                }
            }
            ACTION_CONNECT, ACTION_AUTO -> {
                if (starting || connected) return START_NOT_STICKY
                if (stopping || app.profileBusy) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                val request = requireNotNull(intent)
                val automatic = request.action == ACTION_AUTO
                val ticket = request.getStringExtra("ticket")
                if (request.getStringExtra("profile") != app.nasRegistry.active().id ||
                    (automatic && (ticket == null || ticket != app.automatic.ticket))) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                try {
                    goForeground(if (automatic) "正在自动连接 NAS…" else Text.notificationConnecting)
                } catch (_: RuntimeException) {
                    app.automatic.note(AutomaticConnection.START_BLOCKED)
                    runCatching { reportProblem(AutomaticConnection.START_BLOCKED) }
                    if (!automatic) app.worker.execute { runCatching { app.refreshStatus() } }
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                starting = true
                executor.execute {
                    try { connectOrStop(if (automatic) ticket else null) }
                    finally { starting = false }
                }
            }
            // A null restart or unmarked system intent is not user consent.
            else -> if (!starting && !connected && !app.profileBusy) stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun connectOrStop(ticket: String?) {
        if (stopping) return
        try {
            connect(ticket)
        } catch (error: Exception) {
            if (stopping) return // manual disconnect, revocation or NAS switch owns cleanup
            val message = error.message ?: error.toString()
            app.core.logs.add("connect failed: $message")
            if (ticket != null && app.automatic.notice.isEmpty()) app.automatic.note(AutomaticConnection.FAILED)
            val stopped = disconnect()
            reportProblem(message)
            if (stopped) stopSelf()
        }
    }

    private fun connect(ticket: String?) {
        if (connected) return
        if (ticket != null && ticket != app.automatic.ticket) throw CoreException("自动连接已关闭")
        app.ensureCore()
        if (ticket != null && !app.automatic.valid(ticket)) {
            if (app.automatic.ticket == ticket) app.automatic.disable()
            throw CoreException("NAS 配对已变化，请手动连接")
        }
        sessionCore = app.core
        sessionGeneration = app.core.generation
        // The core may have been started on a previous Wi-Fi/mobile network
        // while the VPN was disconnected. Refresh before candidate gathering.
        app.core.call("network", NetworkInfo.describe(this))
        val plan = app.core.call("prepare")
        if (ticket != null) {
            if (plan.optString("nas_id") != app.nasRegistry.active().nasId) {
                if (app.automatic.ticket == ticket) app.automatic.disable()
                throw CoreException("NAS 配对已变化，请手动连接")
            }
            app.automatic.obstacle()?.let {
                app.automatic.note(it)
                throw CoreException(it)
            }
            if (ticket != app.automatic.ticket) throw CoreException("自动连接已关闭")
        }
        installTunnel(plan, plan.routes(), replace = false)
        prepared = plan
        if (!app.refreshStatus().optBoolean("connected")) throw CoreException("VPN 未能启动，请检查配对和网络")
        connected = true
        watchNetwork()
    }

    private fun JSONObject.routes(): List<String> {
        val routes = getJSONArray("tunnel_subnets")
        return List(routes.length()) { routes.getString(it) }
    }

    private fun installTunnel(prepared: JSONObject, routes: List<String>, replace: Boolean) {
        val core = sessionCore ?: throw CoreException("VPN 会话已关闭")
        if (app.core !== core || core.generation != sessionGeneration || stopping) {
            throw CoreException("VPN 会话已切换")
        }
        val overlay = prepared.getString("route_cidr")
        val (routeAddress, routeBits) = overlay.split("/").let { it[0] to it[1].toInt() }
        val builder = Builder()
            .setSession("NKNGuard")
            .addAddress(prepared.getString("virtual_ip"), 32)
            .addRoute(routeAddress, routeBits)
            .setMtu(prepared.getInt("mtu"))
            .addDisallowedApplication(packageName)
            .setConfigureIntent(mainIntent())
        for (route in routes) {
            val prefix = route.split("/")
            builder.addRoute(prefix[0], prefix[1].toInt())
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Follow the underlying network's metering instead of marking
            // the whole phone metered.
            builder.setMetered(false)
        }
        val tunnel: ParcelFileDescriptor = builder.establish()
            ?: throw CoreException("系统没有授予 VPN 权限，请重新点击连接")
        tunnel.use {
            val token = newToken()
            val args = JSONObject().put("token", token).put("tunnel_subnets", JSONArray(routes))
            if (replace) args.put("session_token", sessionToken)
            core.call(if (replace) "replace_tun" else "connect", args, if (replace) 8_000L else 30_000L) {
                handOver(tunnel, token)
            }
            if (!replace) sessionToken = token
            installedRoutes = routes
        }
    }

    /** Sends the TUN descriptor to the core over its private Unix socket. */
    private fun handOver(tunnel: ParcelFileDescriptor, token: String) {
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress(app.core.fdSocket.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = 5_000
            socket.setFileDescriptorsForSend(arrayOf(tunnel.fileDescriptor))
            socket.outputStream.write("$token\n".toByteArray(Charsets.US_ASCII))
            socket.outputStream.flush()
            val reply = socket.inputStream.bufferedReader().readLine()
            if (reply != "ok") throw CoreException("VPN 接口交接失败：$reply")
        }
    }

    private fun disconnect(): Boolean {
        stopping = true
        unwatchNetwork()
        val hadSession = sessionCore != null
        if (app.core === sessionCore && app.core.isRunning && app.core.generation == sessionGeneration) {
            try {
                app.core.call("disconnect", timeoutMillis = 15_000)
            } catch (error: Exception) {
                app.core.logs.add("disconnect failed: ${error.message}")
                try {
                    app.stopCore()
                } catch (stopError: Exception) {
                    reportProblem("断开失败：${stopError.message}")
                    return false
                }
            }
        }
        connected = false
        sessionGeneration = -1
        sessionCore = null
        sessionToken = ""
        prepared = null
        installedRoutes = emptyList()
        // Reinitialize a terminated fallback core without starting a VPN.
        // This restores the Connect button from authoritative saved state.
        if (hadSession || app.core.isRunning) runCatching { app.refreshStatus() }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        return true
    }

    // onAvailable, onLost and link updates often describe the same switch.
    // Resolve the physical network once, after the callback burst.
    private fun changed(watcher: ConnectivityManager.NetworkCallback, wake: Boolean = false) {
        if (stopping || networkCallback !== watcher) return
        if (wake) wakePending = true
        main.removeCallbacks(applyNetwork)
        main.postDelayed(applyNetwork, 350)
    }

    private val applyNetwork = Runnable {
        val watcher = networkCallback ?: return@Runnable
        val wake = wakePending
        wakePending = false
        runCatching { executor.execute {
            if (!connected || stopping || watcher !== networkCallback) return@execute
            val core = sessionCore ?: return@execute
            if (core !== app.core || core.generation != sessionGeneration) return@execute
            val plan = prepared ?: return@execute
            try {
                val physical = NetworkInfo.underlying(this)
                setUnderlyingNetworks(physical?.let { arrayOf(it) })
                val report = NetworkInfo.describe(this, physical)
                val update = core.call("network", report, timeoutMillis = 10_000)
                // A gap between radios is not proof we have left the LAN.
                if (physical == null || report.getJSONArray("local_addresses").length() == 0 ||
                    stopping || watcher !== networkCallback || !update.has("tunnel_subnets")) return@execute
                val next = update.routes()
                if (installedRoutes != next) {
                    installTunnel(plan, next, replace = true)
                    app.refreshStatus()
                }
                // Doze may have suppressed the radio callbacks. A wake is a
                // hint, never a request to reconnect an ended session or to
                // reset its deadline. A failed hint must not tear down a VPN.
                if (wake && !stopping && watcher === networkCallback &&
                    app.status.optString("connection_phase") == "reconnecting") {
                    runCatching {
                        val live = core.call("status", timeoutMillis = 3_000)
                        if (!stopping && watcher === networkCallback && wakeRetry.take(SystemClock.elapsedRealtime(), live)) {
                            core.call("retry_direct", timeoutMillis = 3_000)
                        }
                    }
                }
            } catch (error: Exception) {
                if (stopping || watcher !== networkCallback) return@execute
                // Never advertise a working VPN after a failed handover.
                val stopped = disconnect()
                reportProblem("网络切换失败，请重新连接。" + (error.message ?: ""))
                if (stopped) stopSelf()
            }
        } }
    }

    private fun watchNetwork() {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            private var lastAvailable: Pair<Network, Boolean>? = null
            override fun onAvailable(network: Network) = changed(this)
            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) = changed(this)
            override fun onLost(network: Network) = changed(this)
            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                if (!blocked) changed(this, wake = true)
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val available = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    (Build.VERSION.SDK_INT < 28 || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
                val state = network to available
                if (state != lastAvailable) {
                    changed(this, wake = available && lastAvailable?.second == false)
                    lastAvailable = state
                }
            }
        }
        // The app is outside its own VPN, so its default network is the real
        // Wi-Fi or mobile data network.
        networkCallback = callback
        manager.registerDefaultNetworkCallback(callback, main)

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED &&
                    context.getSystemService(PowerManager::class.java)?.isDeviceIdleMode != false) return
                changed(callback, wake = true)
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        // Optional: OEMs can restrict these broadcasts. The network callback
        // remains the primary switch trigger.
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            else registerReceiver(receiver, filter)
            wakeReceiver = receiver
        }
    }

    private fun unwatchNetwork() {
        wakeReceiver?.let { runCatching { unregisterReceiver(it) } }
        wakeReceiver = null
        wakePending = false
        val callback = networkCallback ?: return
        networkCallback = null
        main.removeCallbacks(applyNetwork)
        runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback) }
    }

    override fun onRevoke() {
        // Another VPN took over or the user switched ours off in Settings.
        stopping = true
        app.automatic.disable()
        runCatching { executor.execute {
            if (disconnect()) stopSelf()
        } }
    }

    override fun onDestroy() {
        stopping = true
        unwatchNetwork()
        app.removeListener(this)
        // Cleanup continues on the worker; lifecycle callbacks must never
        // wait for IPC or process termination on Android's main thread.
        executor.execute { disconnect() }
        executor.shutdown()
        super.onDestroy()
    }

    // ---- state from the core -------------------------------------------------

    override fun onStatus(status: JSONObject) {
        if (!connected || stopping || status !== app.status) return
        if (!status.optBoolean("connected")) {
            // The core ended the session itself (for example after a
            // revocation); follow it.
            app.automatic.note(AutomaticConnection.FAILED)
            stopping = true
            executor.execute {
                if (disconnect()) stopSelf()
            }
            return
        }
        if (Text.isOnline(status)) app.automatic.note("")
        notify(Text.phaseTitle(status), Text.notificationDetail(status))
    }

    override fun onRevoked(message: String) {
        executor.execute {
            val stopped = disconnect()
            reportProblem(message)
            if (stopped) stopSelf()
        }
    }

    override fun onCoreProblem(message: String) {
        if (!connected || stopping) return
        connected = false
        app.automatic.note(AutomaticConnection.FAILED)
        executor.execute {
            val stopped = disconnect()
            reportProblem(message)
            if (stopped) stopSelf()
        }
    }

    // ---- notification -----------------------------------------------------------

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "NKNGuard 连接状态", NotificationManager.IMPORTANCE_LOW).apply {
                description = "显示 NKNGuard 与 NAS 的连接状态"
                setShowBadge(false)
            },
        )
    }

    private fun mainIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun notification(title: String, detail: String): Notification {
        val stop = PendingIntent.getService(
            this, 1, Intent(this, NkgVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentTitle(title)
            .setContentText(detail)
            .setContentIntent(mainIntent())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "断开", stop).build())
            .build()
    }

    private fun goForeground(title: String) {
        val notification = notification(title, "")
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } catch (_: Exception) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            }
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun notify(title: String, detail: String) {
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification(title, detail))
    }

    private fun reportProblem(message: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(
            PROBLEM_ID,
            Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_tunnel)
                .setContentTitle(if (connected) "NKNGuard 连接问题" else "NKNGuard 已断开")
                .setContentText(message)
                .setStyle(Notification.BigTextStyle().bigText(message))
                .setContentIntent(mainIntent())
                .setAutoCancel(true)
                .build(),
        )
    }

    companion object {
        private const val ACTION_AUTO = "io.github.viperboss.nknguard.AUTO_CONNECT"
        private const val ACTION_SELECT = "nknguard.SELECT_NAS"
        private const val ACTION_ADD_PAIR = "nknguard.ADD_PAIR"
        private const val ACTION_REMOVE = "nknguard.REMOVE_NAS"
        fun selectNas(context: Context, id: String) { context.startService(Intent(context, NkgVpnService::class.java).setAction(ACTION_SELECT).putExtra("profile", id)) }
        fun addAndPair(context: Context, uri: String, name: String) { context.startService(Intent(context, NkgVpnService::class.java).setAction(ACTION_ADD_PAIR).putExtra("uri", uri).putExtra("name", name)) }
        fun removeNas(context: Context, id: String) { context.startService(Intent(context, NkgVpnService::class.java).setAction(ACTION_REMOVE).putExtra("profile", id)) }
        private const val CHANNEL = "tunnel"
        private const val NOTIFICATION_ID = 1
        private const val PROBLEM_ID = 2
        const val ACTION_CONNECT = "io.github.viperboss.nknguard.CONNECT"
        const val ACTION_DISCONNECT = "io.github.viperboss.nknguard.DISCONNECT"

        private fun newToken(): String {
            val bytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            return bytes.joinToString("") { "%02x".format(it) }
        }

        /** VpnService.prepare must have returned null before this is called. */
        fun connect(context: Context) {
            val intent = Intent(context, NkgVpnService::class.java).setAction(ACTION_CONNECT)
                .putExtra("profile", (context.applicationContext as NkgApp).nasRegistry.active().id)
            context.startForegroundService(intent)
        }

        internal fun autoConnect(app: NkgApp, ticket: String) {
            app.startForegroundService(Intent(app, NkgVpnService::class.java).setAction(ACTION_AUTO)
                .putExtra("profile", app.nasRegistry.active().id).putExtra("ticket", ticket))
        }

        fun disconnect(context: Context) {
            (context.applicationContext as NkgApp).automatic.disable()
            context.startService(Intent(context, NkgVpnService::class.java).setAction(ACTION_DISCONNECT))
        }
    }
}
