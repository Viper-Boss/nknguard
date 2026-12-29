package io.github.viperboss.nknguard.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import io.github.viperboss.nknguard.NkgApp
import io.github.viperboss.nknguard.core.NetworkInfo
import io.github.viperboss.nknguard.core.StatusRecovery
import io.github.viperboss.nknguard.vpn.NkgVpnService
import org.json.JSONArray
import org.json.JSONObject
import java.time.OffsetDateTime

class MainActivity : Activity(), NkgApp.Listener {
    private val app get() = application as NkgApp
    private val main = Handler(Looper.getMainLooper())
    private lateinit var palette: Palette

    private lateinit var deviceLine: TextView
    private lateinit var statusDot: View
    private lateinit var statusTitle: TextView
    private lateinit var statusHint: TextView
    private lateinit var connectButton: Button
    private lateinit var resetCredentialsButton: Button
    private lateinit var retryButton: Button
    private lateinit var pairCard: LinearLayout
    private lateinit var pairTitle: TextView
    private lateinit var pairCode: TextView
    private lateinit var pairDetail: TextView
    private lateinit var pairCancel: Button
    private lateinit var rows: LinearLayout
    private lateinit var scanButton: Button
    private lateinit var pasteButton: Button
    private lateinit var forgetButton: Button
    private lateinit var usageCounts: TextView
    private lateinit var usageNote: TextView
    private lateinit var automaticSwitch: Switch
    private lateinit var automaticNote: TextView
    private var renderingAutomatic = false
    private var permissionSlot: String? = null
    private lateinit var nasCards: LinearLayout
    private lateinit var connectionScene: ConnectionSceneView
    private lateinit var natGauge: NatGaugeView
    private lateinit var nasHeading: TextView
    private lateinit var accessLine: TextView
    private lateinit var routeLine: TextView
    private lateinit var timeline: LinearLayout
    private lateinit var timelineTitle: TextView
    private lateinit var timelineBody: LinearLayout
    private var timelineStamp = ""
    private var nasListStamp = ""

    private var status = JSONObject()
    private var pairing: JSONObject? = null
    private var busy = false
	private lateinit var updateActions: UpdateActions
	private lateinit var updateMessage: TextView

    private val ticker = object : Runnable {
        override fun run() {
            render()
            main.postDelayed(this, 1_000)
        }
    }

    // ---- lifecycle ----------------------------------------------------------

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        app.warmUp()
        palette = Palette(resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES)
		updateActions = UpdateActions(this, app) { text -> updateMessage.text = text }
        setContentView(buildLayout())
        if (savedInstanceState == null && intent.data == null && intent.action == Intent.ACTION_MAIN &&
            intent.hasCategory(Intent.CATEGORY_LAUNCHER)) {
            main.post { if (!isFinishing && !isDestroyed) app.automatic.request() }
        }
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        app.addListener(this)
        status = app.status
        pairing = app.pairStatus?.takeIf { it.optString("stage") in setOf("connecting", "waiting") }
        render()
        background { app.refreshStatus() }
        refreshUsage(force = false)
        main.post(ticker)
    }

    override fun onPause() {
        app.removeListener(this)
        main.removeCallbacks(ticker)
        super.onPause()
    }

    private fun handleIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "nknguard") {
            intent.data = null
            startPairing(data.toString())
        }
    }

    // ---- core callbacks -------------------------------------------------------

    override fun onStatus(status: JSONObject) {
        this.status = status
        if (status.optBoolean("paired") && !status.optBoolean("revoked") && pairing?.optString("nas_id") == status.optString("nas_id")) pairing = null
        render()
    }

    override fun onPairStatus(status: JSONObject) {
        when (status.optString("stage")) {
            "approved" -> {
                pairing = null
                toast("NAS 已批准本机，可以连接了")
            }
            else -> pairing = status
        }
        background { app.refreshStatus() }
        render()
    }

    override fun onRevoked(message: String) {
        AlertDialog.Builder(this).setTitle("授权已失效").setMessage(message).setPositiveButton("知道了", null).show()
    }

    override fun onCoreProblem(message: String) {
        toast(message)
    }

    // ---- actions ------------------------------------------------------------------

    private fun primaryAction() = Text.primaryAction(
        status, app.nasRegistry.active().nasId.isNotEmpty(), pairing?.optString("stage"),
    )

    private fun onConnectClicked() {
        when (val action = primaryAction()) {
            Text.PrimaryAction.Restart, Text.PrimaryAction.RetryCredentials -> background { app.refreshStatus() }
            Text.PrimaryAction.Disconnect -> NkgVpnService.disconnect(this)
            Text.PrimaryAction.Pair, Text.PrimaryAction.PairAgain -> showPairingOptions(action)
            Text.PrimaryAction.Connect -> requestVpnConnection()
            Text.PrimaryAction.Starting, Text.PrimaryAction.WaitingForApproval -> Unit
        }
    }

    private fun confirmCredentialRecovery() {
        val entry = app.nasRegistry.active()
        AlertDialog.Builder(this)
            .setTitle("重新配对 ${entry.name}？")
            .setMessage("会先重试读取。如果仍失败，手机会保留旧加密文件并生成新身份。你需要在 NAS 上重新批准这台手机。")
            .setNegativeButton("取消", null)
            .setPositiveButton("继续") { _, _ ->
                background {
                    app.recoverCredentials(entry.id)
                    main.post {
                        if (!isFinishing && !isDestroyed && app.nasRegistry.active().id == entry.id &&
                            StatusRecovery.canPair(app.status)) showPairingOptions(Text.PrimaryAction.PairAgain)
                    }
                }
            }.show()
    }

    private fun showPairingOptions(action: Text.PrimaryAction) {
        val title = if (action == Text.PrimaryAction.PairAgain) "重新配对 ${app.nasRegistry.active().name}" else action.label
        AlertDialog.Builder(this)
            .setTitle(title)
            .setItems(arrayOf("扫描 NAS 二维码", "粘贴配对链接")) { _, choice ->
                if (choice == 0) onScanClicked() else onPasteClicked()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun requestVpnConnection() {
        requestNotifications()
        permissionSlot = app.nasRegistry.active().id
        try {
            val consent = VpnService.prepare(this)
            if (consent != null) startActivityForResult(consent, REQUEST_VPN)
            else startVpn()
        } catch (_: RuntimeException) {
            permissionSlot = null
            toast("系统未允许建立 VPN，请检查 VPN 授权或设备管理策略。")
        }
    }

    private fun startVpn() {
        val slot = permissionSlot
        permissionSlot = null
        if (slot != app.nasRegistry.active().id || app.profileBusy ||
            !app.status.optBoolean("paired") || app.status.optBoolean("revoked")) {
            toast("NAS 配置已变化，请重新点击连接")
            return
        }
        status = JSONObject(status.toString()).put("phase", "connecting").put("connected", true)
        render()
        try {
            NkgVpnService.connect(this)
        } catch (_: RuntimeException) {
            status = app.status
            render()
            toast("VPN 启动被系统限制，请检查权限后重试。")
        }
    }

    private fun toggleAutomatic(checked: Boolean) {
        val automatic = app.automatic
        if (renderingAutomatic || checked == automatic.enabled) return
        if (!checked) {
            automatic.disable()
            renderAutomatic()
            return
        }
        // Keep the switch off until the user confirms a specific pairing.
        renderAutomatic()
        val target = automatic.currentTarget() ?: return toast("请先完成配对并确认这台 NAS 可用。")
        val name = app.nasRegistry.active().name
        AlertDialog.Builder(this)
            .setTitle("自动连接 $name？")
            .setMessage("手机开机首次解锁后，或从桌面冷启动应用时，尝试连接这台 NAS。可能使用移动流量。\n\n连接或恢复超时后停止。手动断开、切换 NAS 或撤销授权会关闭此设置。部分系统还需允许应用自启动。")
            .setNegativeButton("取消", null)
            .setPositiveButton(if (app.status.optBoolean("connected")) "开启" else "开启并连接") { _, _ ->
                val error = automatic.enable(target)
                renderAutomatic()
                toast(error ?: automatic.notice.ifBlank { "已为 $name 开启自动连接" })
            }.show()
    }

    private fun renderAutomatic() {
        val enabled = app.automatic.enabled
        val paired = status.optBoolean("paired") && !status.optBoolean("revoked") &&
            status.optString("phase") !in setOf("credentials_unavailable", "core_unavailable")
        renderingAutomatic = true
        automaticSwitch.isChecked = enabled
        renderingAutomatic = false
        automaticSwitch.isEnabled = !busy && (enabled || (paired && pairing == null))
        val alert = app.automatic.notice.takeIf { enabled }.orEmpty()
        automaticNote.setTextColor(if (alert.isBlank()) palette.muted else palette.pending)
        automaticNote.text = when {
            alert.isNotBlank() -> alert
            enabled -> "${app.nasRegistry.active().name}  ·  开机首次解锁或从桌面冷启动后尝试连接。手动断开会关闭此设置。"
            !paired -> "请先配对 NAS，并手动连接一次完成 VPN 授权。"
            else -> "默认关闭。开启后仅连接当前 NAS，可能使用移动流量。"
        }
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
    }

    private fun onScanClicked() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
            return
        }
        startActivityForResult(Intent(this, ScanActivity::class.java), REQUEST_SCAN)
    }

    private fun onPasteClicked() {
        val clipboard = getSystemService(ClipboardManager::class.java)
        val text = clipboard?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
        if (text.isNullOrEmpty()) {
            toast("剪贴板为空；请先在 NAS 面板复制配对内容")
            return
        }
        startPairing(text)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_CAMERA) {
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                onScanClicked()
            } else {
                toast("没有相机权限；可以改用“粘贴配对内容”")
            }
        }
    }

    @Deprecated("Activity result API without AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_VPN -> if (resultCode == RESULT_OK) startVpn() else {
                permissionSlot = null
                toast("需要允许 VPN 连接才能访问 NAS")
            }
            REQUEST_SCAN -> data?.getStringExtra(ScanActivity.EXTRA_TEXT)?.let { startPairing(it) }
			UpdateActions.PICK_APK -> if (resultCode == RESULT_OK) data?.data?.let { updateActions.importApk(it) }
        }
    }

    private fun startPairing(uri: String) {
        background {
            val invite = app.core.call("parse_invite", JSONObject().put("uri", uri))
            main.post { confirmPairing(uri, invite) }
        }
    }

    private fun confirmPairing(uri: String, invite: JSONObject) {
        val name = EditText(this).apply {
            setText(app.defaultDeviceName)
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine()
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(TextView(this@MainActivity).apply {
                text = "将通过 NKN 向这台 NAS 发送配对申请：\n\nNAS 设备 ID：${invite.optString("nas_id")}\nNAS NKN 地址：${short(invite.optString("nas_address"))}\n\n在 NAS 面板上显示的设备名称："
            })
            addView(name)
        }
        AlertDialog.Builder(this)
            .setTitle("配对 NAS")
            .setView(box)
            .setNegativeButton("取消", null)
            .setPositiveButton("发送申请") { _, _ ->
                val chosen = name.text.toString().trim().ifEmpty { app.defaultDeviceName }
                pairing = JSONObject().put("stage", "connecting").put("nas_id", invite.optString("nas_id"))
                    .put("nas_address", invite.optString("nas_address")).put("expires_at", invite.optString("expires_at"))
                render()
                NkgVpnService.addAndPair(this, uri, chosen)
            }
            .show()
    }

    private fun onPairCancel() {
        val stage = pairing?.optString("stage")
        pairing = null
        render()
        if (stage == "connecting" || stage == "waiting") background { app.core.call("pair_cancel") }
    }

    private fun onForgetClicked() {
        AlertDialog.Builder(this)
            .setTitle("删除这台 NAS")
            .setMessage("将断开连接并删除这台 NAS 的本机凭据，其他 NAS 不受影响。建议同时在 NAS 面板撤销本机授权。")
            .setNegativeButton("取消", null)
            .setPositiveButton("解除配对") { _, _ ->
                NkgVpnService.removeNas(this, app.nasRegistry.active().id)
            }
            .show()
    }

    private fun onCopyDiagnostics() {
        background {
            val text = app.diagnostics()
            main.post {
                getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("NKNGuard 诊断信息", text))
                toast("诊断信息已复制（地址和密钥已脱敏）")
            }
        }
    }

    // ---- anonymous usage statistics ---------------------------------------------------

    /** Reads the counts on a thread of its own: a slow NKN node must not hold up the worker. */
    private fun refreshUsage(force: Boolean) {
        if (!force && app.status.optString("phase") == "credentials_unavailable") return
        Thread {
            try {
                app.ensureCore()
                val result = app.core.call("usage", JSONObject().put("refresh", force), timeoutMillis = 25_000)
                main.post { renderUsage(result) }
            } catch (error: Exception) {
                main.post { if (::usageNote.isInitialized) usageNote.text = "读取使用人数失败：${error.message ?: error}" }
            }
        }.apply { isDaemon = true }.start()
    }

    private fun renderUsage(result: JSONObject) {
        if (!::usageCounts.isInitialized) return
        val counts = result.optJSONObject("counts") ?: JSONObject()
        fun count(key: String) = if (!counts.has(key) || counts.isNull(key)) "—" else counts.optLong(key).toString()
        usageCounts.text = "24 小时  ${count("day")}     30 天  ${count("month")}     90 天  ${count("quarter")}"
        val lastCheckIn = result.optString("last_check_in")
        usageNote.text = buildString {
            append(
                when {
                    !result.optBoolean("enabled") -> "本机统计服务暂不可用。"
                    lastCheckIn.isNotEmpty() && !lastCheckIn.startsWith("0001-") -> "本机已参与统计 · 上次签到 " + lastCheckIn.take(16).replace('T', ' ')
                    else -> "本机已参与统计 · 等待首次签到"
                },
            )
            val error = counts.optString("error")
            if (error.isNotEmpty()) append("\n部分数据读取失败：").append(error)
        }
    }

    private fun copy(label: String, value: String) {
        if (value.isEmpty()) return
        getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, value))
        toast("已复制$label")
    }

    private fun background(work: () -> Unit) {
        app.worker.execute {
            try {
                work()
            } catch (error: Exception) {
                main.post { toast(error.message ?: error.toString()) }
            }
        }
    }

    private fun toast(message: String) = Toast.makeText(this, message, Toast.LENGTH_LONG).show()

    // ---- rendering --------------------------------------------------------------

    private fun render() {
        if (!::statusTitle.isInitialized) return
        val phase = status.optString("phase", "idle")
        val paired = status.optBoolean("paired")
        val revoked = status.optBoolean("revoked") || phase == "revoked"
        val connected = status.optBoolean("connected")
        busy = app.profileBusy
        connectionScene.online = Text.isOnline(status)
        connectionScene.pending = connected && !connectionScene.online
        connectionScene.relay = phase == "relay"
        connectionScene.invalidate()
        natGauge.update(
            if (connected) status.optString("nat_behaviour", "unknown") else "unknown",
            if (connected && status.optBoolean("nat_cached")) status.optLong("nat_measured_at") else 0L
        )
        nasHeading.text = app.nasRegistry.active().name
        val virtualIP = status.optString("nas_virtual_ip").ifBlank { app.nasRegistry.active().virtualIP }
        accessLine.visibility = if (virtualIP.isNotBlank() && paired && !revoked) View.VISIBLE else View.GONE
        accessLine.text = "飞牛访问地址  $virtualIP:5666  ·  复制"
        accessLine.setOnClickListener { if (virtualIP.isNotBlank()) copy("NAS 访问地址", "$virtualIP:5666") }
        val summary = Text.routeSummary(status)
        routeLine.visibility = if (summary.isNotEmpty() && paired && !revoked) View.VISIBLE else View.GONE
        routeLine.text = "$summary  ›"
        renderTimeline(connected)
        renderNasCards()
        renderAutomatic()

        deviceLine.text = when {
            phase == "credentials_unavailable" -> "等待读取本机身份"
            app.info.optString("device_id").isEmpty() -> "正在启动核心…"
            else -> "本机设备 ID：${app.info.optString("device_id")}"
        }
        val action = primaryAction()
        statusTitle.text = when {
            action == Text.PrimaryAction.Starting -> "正在启动客户端…"
            action == Text.PrimaryAction.PairAgain && !revoked -> "需要重新配对"
            else -> Text.phaseTitle(status)
        }
        if (status.optString("connection_phase") == "connecting" && status.optLong("recovery_remaining_seconds") > 0) {
            statusTitle.text = "${statusTitle.text} · ${status.optLong("recovery_remaining_seconds")} 秒"
        }
        val error = status.optString("last_error")
        val hint = if (action == Text.PrimaryAction.PairAgain) {
            "请在这台 NAS 的「配对与授权」中生成新二维码，再点下方按钮扫码或粘贴配对链接。"
        } else Text.phaseHint(status)
        statusHint.text = listOf(hint, if (phase in setOf("error", "core_unavailable", "credentials_unavailable")) error else "")
            .filter { it.isNotEmpty() }.joinToString("\n")
        (statusDot.background as GradientDrawable).setColor(
            when {
                Text.isOnline(status) -> palette.good
                revoked || phase == "error" || phase == "credentials_unavailable" -> palette.bad
                connected -> palette.pending
                else -> palette.idle
            },
        )

        connectButton.text = action.label
        style(connectButton, primary = !connected)
        connectButton.isEnabled = !busy && action.actionable
        resetCredentialsButton.visibility = if (action == Text.PrimaryAction.RetryCredentials) View.VISIBLE else View.GONE
        resetCredentialsButton.isEnabled = !busy
        retryButton.visibility = if (connected && !revoked && status.optString("phase") != "direct") View.VISIBLE else View.GONE
        retryButton.isEnabled = !busy && !status.optBoolean("direct_attempting")
        retryButton.text = if (status.optBoolean("direct_attempting")) "正在尝试直连…" else "重试直连"

        val pairingActive = pairing != null
        scanButton.visibility = if (status.has("paired") && !pairingActive) View.VISIBLE else View.GONE
        scanButton.isEnabled = !busy
        pasteButton.isEnabled = !busy
        pasteButton.visibility = scanButton.visibility
        forgetButton.visibility = if (paired || revoked) View.VISIBLE else View.GONE

        renderPairing()
        if (rows.visibility == View.VISIBLE) renderRows(connected)
    }

    private fun renderNasCards() {
        val devices = app.nasRegistry.list()
        val active = app.nasRegistry.active().id
        val needsRetry = status.optString("phase") == "credentials_unavailable"
        val stamp = devices.toString() + active + busy + (pairing != null) + needsRetry + status.optBoolean("paired")
        if (stamp == nasListStamp) return
        nasListStamp = stamp
        nasCards.removeAllViews()
        devices.forEach { entry ->
            val item = card().apply {
                setPadding(dp(16), dp(14), dp(16), dp(14))
                background = GradientDrawable().apply {
                    cornerRadius = dp(18).toFloat()
                    setColor(if (entry.id == active) Color.parseColor("#173D43") else palette.card)
                    setStroke(dp(1), if (entry.id == active) palette.accent else palette.border)
                }
            }
            val line = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
            line.addView(TextView(this).apply {
                text = entry.name
                textSize = 17f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.text)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            line.addView(TextView(this).apply {
                text = "•••"
                textSize = 21f
                gravity = Gravity.CENTER
                setTextColor(palette.muted)
                contentDescription = "管理 ${entry.name}"
                setPadding(dp(10), dp(4), dp(10), dp(4))
                setOnClickListener { manageNas(entry.id, entry.name) }
            })
            item.addView(line)
            item.addView(TextView(this).apply {
                text = (if (entry.id == active) "当前设备" else "点按切换") + "  ·  " + when {
                    entry.id == active && needsRetry -> "等待读取凭据"
                    entry.id == active && status.has("paired") && !status.optBoolean("paired") -> "等待配对"
                    else -> entry.virtualIP.ifBlank { if (entry.nasId.isBlank()) "等待配对" else "已保存" }
                }
                textSize = 12f
                setTextColor(if (entry.id == active) palette.accent else palette.muted)
                setPadding(0, dp(8), 0, 0)
            })
            item.isEnabled = !busy && pairing == null
            item.setOnClickListener {
                if (entry.id != active && !app.profileBusy && pairing == null) {
                    NkgVpnService.selectNas(this, entry.id)
                    toast("正在切换到 ${entry.name}")
                }
            }
            nasCards.addView(item, spaced().apply { topMargin = dp(10) })
        }
    }

    private fun manageNas(id: String, name: String) {
        if (app.profileBusy || pairing != null) return
        val active = app.nasRegistry.active().id == id
        val actions = if (active) arrayOf("重命名", "删除本机配对", "子网路由") else arrayOf("重命名", "删除本机配对")
        AlertDialog.Builder(this).setTitle(name).setItems(actions) { _, which ->
            if (which == 0) {
                val input = EditText(this).apply { setText(name); setSingleLine() }
                AlertDialog.Builder(this).setTitle("给 NAS 起个名字").setView(input).setNegativeButton("取消", null)
                    .setPositiveButton("保存") { _, _ -> background { app.nasRegistry.rename(id, input.text.toString()); main.post { renderNasCards(); nasHeading.text = app.nasRegistry.active().name } } }.show()
            } else if (which == 1) {
                AlertDialog.Builder(this).setTitle("删除 $name？").setMessage("只删除这台 NAS 在手机上的凭据。建议同时在 NAS 面板撤销授权。")
                    .setNegativeButton("取消", null).setPositiveButton("删除") { _, _ -> NkgVpnService.removeNas(this, id) }.show()
            } else editSubnets(id)
        }.show()
    }

    private fun lines(source: JSONObject, key: String): String {
        val values = source.optJSONArray(key) ?: return ""
        return (0 until values.length()).joinToString("\n") { values.getString(it) }
    }

    private fun renderTimeline(connected: Boolean) {
        val events = status.optJSONArray("connection_events")
        if (events == null || events.length() == 0) {
            timeline.visibility = View.GONE
            timelineBody.visibility = View.GONE
            return
        }
        timeline.visibility = View.VISIBLE
        val ms = status.optLong("first_handshake_ms", -1)
        val title = if (connected) "连接记录" else "上次连接"
        val detail = if (ms >= 0) "首次握手约 " + Text.elapsed(ms) else "尚无握手"
        val open = timelineBody.visibility == View.VISIBLE
        timelineTitle.text = "$title  ·  $detail   " + if (open) "⌃" else "⌄"
        if (!open || timelineStamp == events.toString()) return
        timelineStamp = events.toString()
        timelineBody.removeAllViews()
        for (i in 0 until events.length()) {
            val event = events.getJSONObject(i)
            val latest = i == events.length() - 1
            val line = LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(9), 0, dp(3))
            }
            line.addView(TextView(this).apply {
                text = "●   " + event.getString("label")
                textSize = 14f
                setTextColor(if (latest) palette.accent else palette.muted)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            line.addView(TextView(this).apply {
                text = if (event.optString("step") == "starting") "开始" else "+" + Text.elapsed(event.optLong("elapsed_ms"))
                setTextColor(palette.muted)
                textSize = 12f
            })
            timelineBody.addView(line)
        }
    }

    private fun reviewSubnets(id: String) {
        val snapshot = status
        val offered = snapshot.optJSONObject("subnet_offer")?.optJSONArray("routes")
        val previous = snapshot.optJSONArray("subnet_routes") ?: JSONArray()
        val details = buildString {
            append("本地优先\n").append(lines(snapshot, "local_subnets").ifBlank { "无" })
            append("\n\n经 NAS 隧道\n").append(lines(snapshot, "tunnel_subnets").ifBlank { "无" })
            if (snapshot.optBoolean("route_change_pending")) {
                append("\n\n下次连接\n").append(lines(snapshot, "subnet_routes").ifBlank { "关闭子网" })
            }
            append("\n\n")
            append(when {
                offered == null -> "本次尚未收到 NAS 授权建议。可断开后手动填写。"
                offered.length() == 0 -> "本次连接时 NAS 未授权子网。可清空本机保存的范围。"
                else -> "本次连接时 NAS 提供了 ${offered.length()} 个网段，可选择需要的范围。"
            })
        }
        val core = app.core
        val dialog = AlertDialog.Builder(this).setTitle("子网路由").setMessage(details).setNegativeButton("关闭", null)
        if (offered != null && (offered.length() > 0 || previous.length() > 0)) {
            val choices = Array(offered.length()) { offered.getString(it) }
            val checked = BooleanArray(choices.size) { i -> (0 until previous.length()).any { previous.getString(it) == choices[i] } }
            fun confirm() {
                val selection = choices.filterIndexed { i, _ -> checked[i] }
                val old = lines(snapshot, "subnet_routes").ifBlank { "无" }
                val next = selection.joinToString("\n").ifBlank { "关闭子网" }
                AlertDialog.Builder(this).setTitle("替换这台 NAS 的子网设置？")
                    .setMessage("已保存\n$old\n\n下次连接\n$next\n\n本次连接保持不变。同网段优先本地，离开时自动恢复隧道。")
                    .setNegativeButton("取消", null)
                    .setPositiveButton("确认保存") { _, _ ->
                        background {
                            check(!app.profileBusy && app.core === core && app.nasRegistry.active().id == id) { "NAS 已切换，请重新查看" }
                            core.call("save_subnet_offer", JSONObject()
                                .put("nas_id", snapshot.getString("nas_id")).put("offered", offered)
                                .put("previous", previous).put("selected", JSONArray(selection)))
                            app.refreshStatus()
                            main.post { toast("已保存，下次连接生效") }
                        }
                    }.show()
            }
            dialog.setPositiveButton(if (choices.isEmpty()) "清空配置" else "选择网段") { _, _ ->
                if (choices.isEmpty()) confirm()
                else AlertDialog.Builder(this).setTitle("选择要访问的网段")
                    .setMultiChoiceItems(choices, checked) { _, i, value -> checked[i] = value }
                    .setNegativeButton("取消", null).setPositiveButton("下一步") { _, _ -> confirm() }.show()
            }
        }
        dialog.show()
    }

    private fun editSubnets(id: String) {
        if (status.optBoolean("connected")) {
            reviewSubnets(id)
            return
        }
        background {
            app.ensureCore()
            val core = app.core
            if (app.profileBusy || id != app.nasRegistry.active().id) return@background
            core.call("network", NetworkInfo.describe(this))
            val current = core.call("subnets")
            val routes = current.optJSONArray("routes")
            val conflicts = lines(current, "conflicts")
            val value = if (routes == null) "" else (0 until routes.length()).joinToString("\n") { routes.getString(it) }
            main.post {
                if (app.nasRegistry.active().id != id) return@post
                val input = EditText(this).apply {
                    hint = "192.168.120.0/24"
                    setText(value)
                }
                AlertDialog.Builder(this)
                    .setTitle("子网路由")
                    .setMessage("可粘贴 NAS 授权的网段，每行一条。与本地网段相同时优先本地，离开后自动走隧道。单台远程设备可用 /32。留空关闭。" + if (conflicts.isEmpty()) "" else "\n\n$conflicts")
                    .setView(input)
                    .setNegativeButton("取消", null)
                    .setPositiveButton("保存") { _, _ ->
                        if (app.nasRegistry.active().id != id) return@setPositiveButton
                        val text = input.text.toString()
                        background {
                            check(!app.profileBusy && core === app.core && id == app.nasRegistry.active().id) { "已切换 NAS，请重新设置" }
                            val saved = core.call("subnets", JSONObject().put("routes", text))
                            app.refreshStatus()
                            val overlaps = lines(saved, "conflicts")
                            main.post {
                                if (overlaps.isEmpty()) toast("已保存，连接后生效")
                                else AlertDialog.Builder(this).setTitle("已保存，请留意网段重叠").setMessage(overlaps).setPositiveButton("知道了", null).show()
                            }
                        }
                    }.show()
            }
        }
    }

    private fun renderPairing() {
        val current = pairing
        pairCard.visibility = if (current == null) View.GONE else View.VISIBLE
        if (current == null) return
        val expires = runCatching { OffsetDateTime.parse(current.optString("expires_at")).toEpochSecond() }.getOrDefault(0L)
        val left = (expires - System.currentTimeMillis() / 1000).coerceAtLeast(0)
        when (current.optString("stage")) {
            "connecting" -> {
                pairTitle.text = "正在连接 NKN 网络并发送申请…"
                pairCode.text = "··· ···"
            }
            "waiting" -> {
                pairTitle.text = "请在 NAS 面板核对验证码后批准"
                pairCode.text = Text.code(current.optString("code"))
            }
            "failed" -> {
                pairTitle.text = "配对未完成"
                pairCode.text = ""
            }
        }
        pairDetail.text = buildString {
            append("NAS：").append(current.optString("nas_id"))
            if (current.optString("stage") == "failed") {
                append("\n").append(current.optString("error"))
            } else if (expires > 0) {
                append("\n二维码剩余有效时间：").append(left / 60).append(" 分 ").append(left % 60).append(" 秒")
            }
        }
        pairCancel.text = if (current.optString("stage") == "failed") "关闭" else "取消配对"
    }

    private fun renderRows(connected: Boolean) {
        rows.removeAllViews()
        fun row(label: String, value: String, copyable: Boolean = false) {
            if (value.isEmpty()) return
            rows.addView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(8), 0, dp(8))
                addView(TextView(this@MainActivity).apply {
                    text = label
                    setTextColor(palette.muted)
                    textSize = 12f
                })
                addView(TextView(this@MainActivity).apply {
                    text = value
                    setTextColor(palette.text)
                    textSize = 15f
                    setTextIsSelectable(!copyable)
                    if (copyable) {
                        typeface = Typeface.MONOSPACE
                        setOnClickListener { copy(label, value) }
                    }
                })
            })
        }
        row("NAS NKN 地址（点按复制）", status.optString("nas_address"), copyable = true)
        row("NAS 设备 ID", status.optString("nas_id"))
        if (connected) {
            row("隧道接管网段", status.optString("route_cidr"))
            row("隧道子网", lines(status, "tunnel_subnets"))
            row("本地优先 · 离开后自动恢复", lines(status, "local_subnets"))
            row("NAS 虚拟地址范围", status.optString("allowed_cidr").ifEmpty { "等待 NAS 验证信息" })
        }
        row("连接用途", "仅连接 NAS 和你选择的授权子网，普通上网保持原路由。")
        if (connected && status.optString("phase") != "direct") {
            val retryAt = runCatching { OffsetDateTime.parse(status.optString("next_direct_retry")).toInstant().toEpochMilli() }.getOrDefault(0)
            val seconds = maxOf(0, (retryAt - System.currentTimeMillis()) / 1000)
            row("自动尝试直连", if (status.optBoolean("direct_attempting")) "正在探测；失败后恢复中继" else if (seconds > 0) "约 ${seconds} 秒后再次尝试" else "等待 NAS 最新地址，后台自动重试")
            row("切换说明", "直连与中继共用同一个 NAS 虚拟 IP。探测时可能短暂停顿，失败后恢复现有中继。")
        }
        if (connected) row("DHT 备用发现", when {
            !status.optBoolean("dht_enabled") -> "未启用"
            status.optBoolean("dht_fallback_active") -> "备用发现已启用 · ${status.optInt("dht_peers")} 个邻居"
            else -> "NKN 优先 · 待命 · ${status.optInt("dht_peers")} 个邻居"
        })
        val nasIP = status.optString("nas_virtual_ip")
        if (nasIP.isNotEmpty()) {
            row("NAS 虚拟 IP（点按复制）", nasIP, copyable = true)
            row("飞牛客户端服务器地址（点按复制）", "$nasIP:5666", copyable = true)
            row("使用方法", "NKNGuard 显示已连接后，在飞牛客户端填写上面的服务器地址。若改过飞牛端口，请替换 5666。")
        } else {
            row("飞牛客户端服务器地址", "连接后自动显示 NAS 虚拟 IP；无需填写 NKN 地址。")
        }
        if (connected) {
            row("本机虚拟 IP", status.optString("virtual_ip"))
            row("链路", Text.path(status))
            row("WireGuard 端点", status.optString("endpoint"))
            row("最近握手", Text.handshake(status))
            row("流量", "接收 ${Text.bytes(status.optLong("rx_bytes"))} · 发送 ${Text.bytes(status.optLong("tx_bytes"))}")
            row("本机 NKN 地址", status.optString("nkn_address").let { if (it.isEmpty()) "连接中…" else short(it) })
        }
    }

    private fun short(address: String): String =
        if (address.length > 28) address.take(18) + "…" + address.takeLast(8) else address

    // ---- layout -------------------------------------------------------------------

    private fun buildLayout(): View {
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(24))
        }
        column.addView(TextView(this).apply {
            text = "NKNGuard"
            textSize = 30f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
        })
        column.addView(TextView(this).apply {
            text = "我的文件，随时在身边。"
            textSize = 13f
            setTextColor(palette.muted)
            setPadding(0, dp(5), 0, dp(6))
        })
        deviceLine = TextView(this).apply {
            textSize = 12f
            setTextColor(palette.muted)
            setTextIsSelectable(true)
        }
        column.addView(deviceLine)

        val card = card()
        nasHeading = TextView(this).apply {
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.accent)
        }
        card.addView(nasHeading)
        connectionScene = ConnectionSceneView(this)
        card.addView(connectionScene, LinearLayout.LayoutParams(-1, dp(132)))
        val head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusDot = View(this).apply {
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(palette.idle) }
        }
        head.addView(statusDot, LinearLayout.LayoutParams(dp(14), dp(14)).apply { marginEnd = dp(12) })
        statusTitle = TextView(this).apply {
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
        }
        head.addView(statusTitle)
        card.addView(head)
        statusHint = TextView(this).apply {
            textSize = 14f
            setTextColor(palette.muted)
            setPadding(0, dp(8), 0, 0)
        }
        card.addView(statusHint)
        connectButton = button("正在启动…") { onConnectClicked() }.also { it.isEnabled = false }
        card.addView(connectButton, spaced())
        resetCredentialsButton = button("保留旧凭据并重新配对") { confirmCredentialRecovery() }.also {
            style(it, primary = false)
            it.visibility = View.GONE
        }
        card.addView(resetCredentialsButton, spaced())
        accessLine = TextView(this).apply {
            textSize = 13f
            setTextColor(palette.accent)
            setPadding(0, dp(14), 0, dp(2))
        }
        card.addView(accessLine)
        routeLine = TextView(this).apply {
            setTextColor(palette.accent)
            textSize = 14f
            setPadding(0, dp(14), 0, dp(10))
            setOnClickListener { if (!app.profileBusy) editSubnets(app.nasRegistry.active().id) }
        }
        card.addView(routeLine)
        column.addView(card, spaced())

        timeline = card().apply { visibility = View.GONE }
        timelineTitle = TextView(this).apply {
            setTextColor(palette.text)
            typeface = Typeface.DEFAULT_BOLD
            textSize = 14f
            setPadding(0, dp(4), 0, dp(4))
        }
        timelineBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        timeline.addView(timelineTitle)
        timeline.addView(timelineBody)
        timeline.setOnClickListener {
            timelineBody.visibility = if (timelineBody.visibility == View.GONE) View.VISIBLE else View.GONE
            renderTimeline(status.optBoolean("connected"))
        }
        column.addView(timeline, spaced())

        retryButton = button("重试直连") {
            background {
                app.core.call("retry_direct")
                main.post { toast("已安排直连探测，NAS 地址保持不变") }
            }
        }.also { style(it, primary = false); it.visibility = View.GONE }
        column.addView(retryButton, spaced())

        pairCard = card().apply { visibility = View.GONE }
        pairTitle = TextView(this).apply {
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
        }
        pairCode = TextView(this).apply {
            textSize = 44f
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(palette.accent)
            gravity = Gravity.CENTER
            setPadding(0, dp(12), 0, dp(12))
        }
        pairDetail = TextView(this).apply {
            textSize = 13f
            setTextColor(palette.muted)
        }
        pairCancel = button("取消配对") { onPairCancel() }.also { style(it, primary = false) }
        pairCard.addView(pairTitle)
        pairCard.addView(pairCode)
        pairCard.addView(pairDetail)
        pairCard.addView(pairCancel, spaced())
        column.addView(pairCard, spaced())

        column.addView(TextView(this).apply {
            text = "我的 NAS"
            textSize = 19f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
            setPadding(0, dp(24), 0, 0)
        })
        nasCards = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        column.addView(nasCards)

        scanButton = button("＋ 扫码添加 NAS") { onScanClicked() }
        pasteButton = button("粘贴配对内容") { onPasteClicked() }.also { style(it, primary = false) }
        val addActions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        addActions.addView(scanButton, LinearLayout.LayoutParams(0, -2, 1f).apply { marginEnd = dp(8) })
        addActions.addView(pasteButton, LinearLayout.LayoutParams(0, -2, 1f))
        scanButton.textSize = 14f
        pasteButton.textSize = 14f
        column.addView(addActions, spaced())

        val natCard = card()
        val natHead = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        natHead.addView(TextView(this).apply {
            text = "网络直连条件"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
        }, LinearLayout.LayoutParams(0, -2, 1f))
        natHead.addView(TextView(this).apply {
            text = "四类 NAT  ⓘ"
            textSize = 12f
            setTextColor(palette.accent)
            setPadding(dp(8), dp(6), 0, dp(6))
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity).setTitle("传统四类 NAT")
                    .setMessage("绿色 · 全锥型\n映射稳定，入站限制较少。\n\n青绿 · 地址受限锥型\n只接收已联系过的地址。\n\n黄色 · 端口受限锥型\n还需匹配已联系过的端口。\n\n红色 · 对称型\n不同目标可能使用不同映射。\n\n当前测量的是映射行为，尚未测量入站过滤，不能细分前三种锥型。指针仅为条件参考，直连是否可用以真实握手为准。IPv6 与局域网仍会独立尝试直连。")
                    .setPositiveButton("知道了", null).show()
            }
        })
        natCard.addView(natHead)
        natGauge = NatGaugeView(this).apply { contentDescription = "NAT 映射条件尚未测定，连接后自动探测" }
        // Keep the dial aspect ratio on tablets and honour large text settings.
        natCard.addView(natGauge, LinearLayout.LayoutParams(-1, -2))
        natCard.addView(TextView(this).apply {
            text = "绿色条件较好，红色限制较多；灰色表示尚无探测结果。实际连接以握手为准。"
            textSize = 11f
            setTextColor(palette.muted)
            setPadding(0, dp(6), 0, 0)
        })
        column.addView(natCard, spaced())

        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val detailCard = card()
        val detailsTitle = TextView(this).apply {
            text = "连接详情与访问地址  ›"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
            setPadding(0, dp(4), 0, dp(4))
            setOnClickListener {
                rows.visibility = if (rows.visibility == View.VISIBLE) View.GONE else View.VISIBLE
                if (rows.visibility == View.VISIBLE) renderRows(status.optBoolean("connected"))
            }
        }
        detailCard.addView(detailsTitle)
        detailCard.addView(rows)
        rows.visibility = View.GONE
        column.addView(detailCard, spaced())

        val automaticCard = card()
        automaticSwitch = Switch(this).apply {
            text = "启动时自动连接"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
            minHeight = dp(48)
            setOnCheckedChangeListener { _, checked -> toggleAutomatic(checked) }
        }
        automaticNote = TextView(this).apply {
            textSize = 13f
            setTextColor(palette.muted)
            setPadding(0, dp(3), 0, dp(4))
        }
        automaticCard.addView(automaticSwitch, LinearLayout.LayoutParams(-1, -2))
        automaticCard.addView(automaticNote)
        column.addView(automaticCard, spaced())

        val usageCard = card()
        usageCard.addView(TextView(this).apply {
            text = "NKNGuard 使用人数"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
        })
        usageCard.addView(TextView(this).apply {
            text = "最近运行过 NKNGuard 的设备数，来自 NKN 链上的匿名订阅"
            textSize = 12f
            setTextColor(palette.muted)
        })
        usageCounts = TextView(this).apply {
            text = "24 小时  —     30 天  —     90 天  —"
            textSize = 17f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.text)
            setPadding(0, dp(10), 0, dp(4))
            setOnClickListener { refreshUsage(force = true) }
        }
        usageCard.addView(usageCounts)
        usageNote = TextView(this).apply {
            text = "正在读取…"
            textSize = 12f
            setTextColor(palette.muted)
        }
        usageCard.addView(usageNote)
        usageCard.addView(TextView(this).apply {
            text = "本机自动参与统计，每天最多提交 3 个零手续费 NKN 链上订阅，公开一个独立派生的匿名公钥，不含设备名、配对、文件或流量信息。NKN 节点能看到连接 IP。点按人数可刷新。"
            textSize = 11f
            setTextColor(palette.muted)
            setPadding(0, dp(6), 0, 0)
        })
        column.addView(usageCard, spaced())

		val updateCard = card()
		updateCard.addView(TextView(this).apply { text = "应用更新"; textSize = 18f; typeface = Typeface.DEFAULT_BOLD; setTextColor(palette.text) })
		@Suppress("DEPRECATION")
		val appVersion = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
		updateMessage = TextView(this).apply { text = "当前：$appVersion · 从 GitHub 手动检查更新"; textSize = 12f; setTextColor(palette.muted); setPadding(0, dp(8), 0, dp(8)) }
		updateCard.addView(updateMessage)
		updateCard.addView(button("检查更新") { updateActions.check() })
		updateCard.addView(button("选择本地 APK 更新") { updateActions.chooseLocal() }.also { style(it, primary = false) })
		updateCard.addView(button("安装已下载更新") { updateActions.install() }.also { style(it, primary = false) })
		column.addView(updateCard, spaced())
        column.addView(button("复制诊断信息") { onCopyDiagnostics() }.also { style(it, primary = false) }, spaced())
        forgetButton = button("删除当前 NAS") { onForgetClicked() }.also { style(it, primary = false, danger = true) }
        column.addView(forgetButton, spaced())

        return ScrollView(this).apply {
            setBackgroundColor(palette.background)
            isFillViewport = true
            addView(column)
            setOnApplyWindowInsetsListener { view, insets ->
                // Android 15 draws apps edge to edge; keep content clear of the
                // status and navigation bars.
                if (Build.VERSION.SDK_INT >= 30) {
                    val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                    view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                } else {
                    @Suppress("DEPRECATION")
                    view.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
                }
                insets
            }
        }
    }

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(18), dp(16), dp(18), dp(16))
        background = GradientDrawable().apply {
            cornerRadius = dp(22).toFloat()
            setColor(palette.card)
            setStroke(dp(1), palette.border)
        }
    }

    private fun button(label: String, action: () -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 16f
        setOnClickListener { action() }
        style(this, primary = true)
    }

    private fun style(button: Button, primary: Boolean, danger: Boolean = false) {
        button.background = GradientDrawable().apply {
            cornerRadius = dp(12).toFloat()
            if (primary) {
                setColor(palette.accent)
            } else {
                setColor(Color.TRANSPARENT)
                setStroke(dp(1), if (danger) palette.bad else palette.border)
            }
        }
        button.setTextColor(if (primary) Color.parseColor("#092A2E") else if (danger) palette.bad else palette.text)
        button.minHeight = dp(54)
    }

    private fun spaced() = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
        topMargin = dp(14)
    }

    private fun dp(value: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    private class Palette(dark: Boolean) {
        val background = Color.parseColor("#091522")
        val card = Color.parseColor("#112537")
        val text = Color.parseColor("#EDF5F8")
        val muted = Color.parseColor("#96AEC1")
        val border = Color.parseColor("#20394B")
        val accent = Color.parseColor("#4DE2BE")
        val good = Color.parseColor("#2DA44E")
        val pending = Color.parseColor("#D29922")
        val bad = Color.parseColor("#CF222E")
        val idle = if (dark) Color.parseColor("#6E7681") else Color.parseColor("#8C959F")
    }

    companion object {
        private const val REQUEST_VPN = 1
        private const val REQUEST_SCAN = 2
        private const val REQUEST_CAMERA = 3
        private const val REQUEST_NOTIFICATIONS = 4
    }
}
