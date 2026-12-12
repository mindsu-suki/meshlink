package com.meshlink.app

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.meshlink.core.mobile.Mobile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

class MainActivity : AppCompatActivity(), CoroutineScope by MainScope() {

    companion object {
        private const val REQ_NOTIF_PERM = 101
    }

    private lateinit var tvSubtitle: TextView
    private lateinit var tvStatusBadge: TextView
    private lateinit var tvErrorBanner: TextView

    // Login views
    private lateinit var cardLogin: View
    private lateinit var tabPassword: TextView
    private lateinit var tabCode: TextView
    private lateinit var etServer: EditText
    private lateinit var etDeviceName: EditText
    private lateinit var panelPassword: View
    private lateinit var etUsername: EditText
    private lateinit var etPassword: EditText
    private lateinit var btnLoginDirect: TextView
    private lateinit var panelCode: View
    private lateinit var btnGetCode: TextView
    private lateinit var boxCodeResult: View
    private lateinit var tvUserCode: TextView
    private lateinit var tvCodePollStatus: TextView
    private lateinit var btnCopyCode: TextView
    private lateinit var btnOpenApprove: TextView

    // Dashboard views
    private lateinit var panelDashboard: View
    private lateinit var tvDeviceTitle: TextView
    private lateinit var tvAccountMeta: TextView
    private lateinit var btnToggleRun: TextView
    private lateinit var btnRepunch: TextView
    private lateinit var btnBattery: TextView
    private lateinit var btnLogout: TextView
    private lateinit var tvEntryCount: TextView
    private lateinit var tvEntriesEmpty: TextView
    private lateinit var listEntries: LinearLayout
    private lateinit var tvPeerCount: TextView
    private lateinit var tvPeersEmpty: TextView
    private lateinit var listPeers: LinearLayout
    private lateinit var btnToggleLogs: View
    private lateinit var tvLogToggleLabel: TextView
    private lateinit var boxLogs: View
    private lateinit var tvLogs: TextView
    private lateinit var btnCopyLogs: TextView
    private lateinit var btnCheckUpdate: TextView
    private lateinit var tvUpdateStatus: TextView

    private var isBound = false
    private var isRunning = false
    private var logsExpanded = false
    private var currentApproveUrl: String = ""
    private var currentUserCode: String = ""
    private var pollCodeJob: Job? = null
    private var refreshJob: Job? = null
    private var updateJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        bindViews()
        initDefaults()
        bindActions()
        reloadProfile()
    }

    override fun onResume() {
        super.onResume()
        if (isBound && MeshLinkPreferences.autoConnect(this) &&
            MeshLinkPreferences.hasBinding(this) && !Mobile.isRunning()
        ) {
            MeshLinkService.start(this)
        }
        startRefreshLoop()
        checkForUpdate()
    }

    override fun onPause() {
        super.onPause()
        refreshJob?.cancel()
        refreshJob = null
    }

    override fun onDestroy() {
        pollCodeJob?.cancel()
        refreshJob?.cancel()
        cancel()
        super.onDestroy()
    }

    private fun bindViews() {
        tvSubtitle = findViewById(R.id.tvSubtitle)
        tvStatusBadge = findViewById(R.id.tvStatusBadge)
        tvErrorBanner = findViewById(R.id.tvErrorBanner)

        cardLogin = findViewById(R.id.cardLogin)
        tabPassword = findViewById(R.id.tabPassword)
        tabCode = findViewById(R.id.tabCode)
        etServer = findViewById(R.id.etServer)
        etDeviceName = findViewById(R.id.etDeviceName)
        panelPassword = findViewById(R.id.panelPassword)
        etUsername = findViewById(R.id.etUsername)
        etPassword = findViewById(R.id.etPassword)
        btnLoginDirect = findViewById(R.id.btnLoginDirect)
        panelCode = findViewById(R.id.panelCode)
        btnGetCode = findViewById(R.id.btnGetCode)
        boxCodeResult = findViewById(R.id.boxCodeResult)
        tvUserCode = findViewById(R.id.tvUserCode)
        tvCodePollStatus = findViewById(R.id.tvCodePollStatus)
        btnCopyCode = findViewById(R.id.btnCopyCode)
        btnOpenApprove = findViewById(R.id.btnOpenApprove)

        panelDashboard = findViewById(R.id.panelDashboard)
        tvDeviceTitle = findViewById(R.id.tvDeviceTitle)
        tvAccountMeta = findViewById(R.id.tvAccountMeta)
        btnToggleRun = findViewById(R.id.btnToggleRun)
        btnRepunch = findViewById(R.id.btnRepunch)
        btnBattery = findViewById(R.id.btnBattery)
        btnLogout = findViewById(R.id.btnLogout)
        tvEntryCount = findViewById(R.id.tvEntryCount)
        tvEntriesEmpty = findViewById(R.id.tvEntriesEmpty)
        listEntries = findViewById(R.id.listEntries)
        tvPeerCount = findViewById(R.id.tvPeerCount)
        tvPeersEmpty = findViewById(R.id.tvPeersEmpty)
        listPeers = findViewById(R.id.listPeers)
        btnToggleLogs = findViewById(R.id.btnToggleLogs)
        tvLogToggleLabel = findViewById(R.id.tvLogToggleLabel)
        boxLogs = findViewById(R.id.boxLogs)
        tvLogs = findViewById(R.id.tvLogs)
        btnCopyLogs = findViewById(R.id.btnCopyLogs)
        btnCheckUpdate = findViewById(R.id.btnCheckUpdate)
        tvUpdateStatus = findViewById(R.id.tvUpdateStatus)
    }

    private fun checkForUpdate() {
        if (!isBound || updateJob?.isActive == true) return
        tvUpdateStatus.text = "正在检查更新…"
        tvUpdateStatus.setTextColor(ContextCompat.getColor(this, R.color.status_amber))
        updateJob = launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { ApkUpdate.fetch(applicationContext) }
            }
            val apk = result.getOrNull()
            val error = result.exceptionOrNull()
            if (error != null) {
                Log.w("MeshLinkUpdate", "更新检查失败", error)
                tvUpdateStatus.text = "更新检查失败，点击重试"
                tvUpdateStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.status_red))
            } else if (apk != null) {
                tvUpdateStatus.text = "新版已下载，请确认安装"
                tvUpdateStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.status_green))
                if (!isFinishing && !isDestroyed) ApkUpdate.prompt(this@MainActivity, apk)
            } else {
                tvUpdateStatus.text = "当前已是最新版本"
                tvUpdateStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
            }
        }
    }

    private fun initDefaults() {
        val model = Build.MODEL?.trim().orEmpty().ifEmpty { "Android" }
        etDeviceName.setText(model)
        val defaultServer = Mobile.getDefaultServerURL().ifBlank { BuildConfig.DEFAULT_SERVER_URL }
        if (defaultServer.isNotBlank()) {
            etServer.setText(defaultServer)
        }
        selectLoginTab(usePassword = true)
    }

    private fun selectLoginTab(usePassword: Boolean) {
        if (usePassword) {
            tabPassword.setBackgroundResource(R.drawable.bg_btn_primary)
            tabPassword.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            tabCode.setBackgroundResource(R.drawable.bg_btn_subtle)
            tabCode.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            panelPassword.visibility = View.VISIBLE
            panelCode.visibility = View.GONE
            pollCodeJob?.cancel()
        } else {
            tabCode.setBackgroundResource(R.drawable.bg_btn_primary)
            tabCode.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            tabPassword.setBackgroundResource(R.drawable.bg_btn_subtle)
            tabPassword.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            panelPassword.visibility = View.GONE
            panelCode.visibility = View.VISIBLE
        }
    }

    private fun bindActions() {
        tabPassword.setOnClickListener { selectLoginTab(true) }
        tabCode.setOnClickListener { selectLoginTab(false) }

        btnLoginDirect.setOnClickListener { doDirectLogin() }
        btnGetCode.setOnClickListener { doStartDeviceCode() }
        btnCopyCode.setOnClickListener {
            if (currentUserCode.isNotBlank()) {
                copyText("MeshLink授权码", currentUserCode, "已复制授权码: $currentUserCode")
            }
        }
        btnOpenApprove.setOnClickListener {
            if (currentApproveUrl.isNotBlank()) {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(currentApproveUrl)))
                } catch (e: Exception) {
                    toast("无法打开浏览器: ${e.message}")
                }
            }
        }

        btnToggleRun.setOnClickListener {
            if (isRunning) {
                MeshLinkService.stop(this)
                toast("正在停止 MeshLink...")
            } else {
                requestNotifPermissionIfNeeded()
                MeshLinkService.start(this)
                toast("正在启动 MeshLink...")
            }
        }

        btnRepunch.setOnClickListener {
            if (!isRunning) {
                toast("请先启动 MeshLink")
                return@setOnClickListener
            }
            Mobile.triggerRepunch()
            toast("已触发重新打洞")
        }

        btnBattery.setOnClickListener { showBackgroundSettings() }

        btnLogout.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("切换账号 / 解绑本机")
                .setMessage("将停止当前连接并清除本机登录凭证，确定继续吗？")
                .setPositiveButton("确定") { _, _ ->
                    doClearBinding()
                }
                .setNegativeButton("取消", null)
                .show()
        }

        btnToggleLogs.setOnClickListener {
            logsExpanded = !logsExpanded
            boxLogs.visibility = if (logsExpanded) View.VISIBLE else View.GONE
            tvLogToggleLabel.text = if (logsExpanded) "收起" else "展开"
        }

        btnCopyLogs.setOnClickListener {
            copyText("MeshLink日志", tvLogs.text.toString(), "已复制运行日志")
        }
        btnCheckUpdate.text = "检查更新 · ${BuildConfig.VERSION_NAME}"
        btnCheckUpdate.setOnClickListener { checkForUpdate() }
    }

    private fun reloadProfile() {
        val cfgPath = MeshLinkService.configPath(this)
        val prof = try {
            JSONObject(Mobile.loadProfileJSON(cfgPath))
        } catch (_: Exception) {
            JSONObject()
        }
        val server = prof.optString("server", "")
        if (server.isNotBlank() && etServer.text.isNullOrBlank()) {
            etServer.setText(server)
        } else if (server.isNotBlank()) {
            etServer.setText(server)
        }
        val devName = prof.optString("device_name", "")
        if (devName.isNotBlank()) {
            etDeviceName.setText(devName)
        }

        isBound = prof.optBoolean("bound", false)
        if (isBound) {
            cardLogin.visibility = View.GONE
            panelDashboard.visibility = View.VISIBLE
            tvDeviceTitle.text = devName.ifBlank { "Android" }
            val user = prof.optString("username", "")
            val meta = buildString {
                if (user.isNotBlank()) append("账号: $user · ")
                append(server)
            }
            tvAccountMeta.text = meta
        } else {
            cardLogin.visibility = View.VISIBLE
            panelDashboard.visibility = View.GONE
            updateStatusBadge("stopped", false)
        }
    }

    private fun doDirectLogin() {
        val server = etServer.text.toString().trim()
        val devName = etDeviceName.text.toString().trim()
        val username = etUsername.text.toString().trim()
        val password = etPassword.text.toString()
        if (server.isBlank()) {
            showError("请填写服务器地址，例如 https://your-server.example.com/_p2p")
            return
        }
        if (username.isBlank() || password.isBlank()) {
            showError("请填写账号和密码")
            return
        }
        clearError()
        btnLoginDirect.isEnabled = false
        btnLoginDirect.text = "正在登录绑定..."
        val cfgPath = MeshLinkService.configPath(this)

        launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    Mobile.loginDirect(server, username, password, devName, cfgPath)
                }
            }
            btnLoginDirect.isEnabled = true
            btnLoginDirect.text = "登录并绑定设备"
            result.onSuccess {
                etPassword.setText("")
                toast("绑定成功，正在自动连接...")
                reloadProfile()
                requestNotifPermissionIfNeeded()
                MeshLinkService.start(this@MainActivity)
                checkForUpdate()
            }.onFailure { err ->
                showError("登录失败: ${err.message ?: "未知错误"}")
            }
        }
    }

    private fun doStartDeviceCode() {
        val server = etServer.text.toString().trim()
        val devName = etDeviceName.text.toString().trim()
        if (server.isBlank()) {
            showError("请填写服务器地址")
            return
        }
        clearError()
        pollCodeJob?.cancel()
        btnGetCode.isEnabled = false
        btnGetCode.text = "正在获取授权码..."

        launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    JSONObject(Mobile.startDeviceCode(server, devName))
                }
            }
            btnGetCode.isEnabled = true
            btnGetCode.text = "重新获取授权码"
            res.onSuccess { obj ->
                val deviceCode = obj.optString("device_code", "")
                val userCode = obj.optString("user_code", "")
                val approveUrl = obj.optString("approve_url", "")
                val expiresIn = obj.optInt("expires_in", 300)
                currentUserCode = userCode
                currentApproveUrl = approveUrl
                tvUserCode.text = userCode
                tvCodePollStatus.text = "等待网页批准中（有效期 ${expiresIn / 60} 分钟）..."
                tvCodePollStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.status_amber))
                boxCodeResult.visibility = View.VISIBLE
                startPollingDeviceCode(server, deviceCode)
            }.onFailure { err ->
                showError("获取授权码失败: ${err.message ?: "未知错误"}")
            }
        }
    }

    private fun startPollingDeviceCode(server: String, deviceCode: String) {
        val cfgPath = MeshLinkService.configPath(this)
        pollCodeJob?.cancel()
        pollCodeJob = launch {
            while (isActive) {
                delay(2000L)
                val pollRes = withContext(Dispatchers.IO) {
                    runCatching {
                        JSONObject(Mobile.pollDeviceCode(server, deviceCode, cfgPath))
                    }
                }
                pollRes.onSuccess { obj ->
                    when (obj.optString("status")) {
                        "approved" -> {
                            tvCodePollStatus.text = "已批准！正在启动连接..."
                            tvCodePollStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.status_green))
                            boxCodeResult.visibility = View.GONE
                            toast("设备绑定成功")
                            reloadProfile()
                            requestNotifPermissionIfNeeded()
                            MeshLinkService.start(this@MainActivity)
                            checkForUpdate()
                            return@launch
                        }
                        "expired" -> {
                            tvCodePollStatus.text = "授权码已过期，请点击上方重新获取"
                            tvCodePollStatus.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.status_red))
                            return@launch
                        }
                    }
                }
            }
        }
    }

    private fun doClearBinding() {
        val cfgPath = MeshLinkService.configPath(this)
        MeshLinkService.stop(this)
        launch {
            withContext(Dispatchers.IO) {
                runCatching { Mobile.clearBinding(cfgPath) }
            }
            clearError()
            reloadProfile()
            toast("已清除本机登录凭证")
        }
    }

    private fun startRefreshLoop() {
        refreshJob?.cancel()
        refreshJob = launch {
            while (isActive) {
                renderLiveState()
                delay(1000L)
            }
        }
    }

    private fun renderLiveState() {
        val stateObj = try {
            JSONObject(Mobile.getStateJSON())
        } catch (_: Exception) {
            return
        }
        val running = stateObj.optBoolean("running", false)
        val connected = stateObj.optBoolean("connected", false)
        val state = stateObj.optString("state", "stopped")
        val lastErr = stateObj.optString("last_error", "")
        isRunning = running

        if (state == "revoked" && isBound) {
            showError(lastErr.ifBlank { "设备已被控制台解绑，请重新登录" })
            reloadProfile()
            return
        }
        if (!isBound) {
            return
        }

        if (lastErr.isNotBlank() && !connected) {
            showError(lastErr)
        } else if (connected) {
            clearError()
        }

        updateStatusBadge(state, connected)

        val devName = stateObj.optString("device_name", "")
        if (devName.isNotBlank()) {
            tvDeviceTitle.text = devName
        }
        val user = stateObj.optString("username", "")
        val server = stateObj.optString("server", "")
        val nat = stateObj.optString("nat_type", "")
        val localIpv6 = stateObj.optString("local_ipv6", "")
        if (server.isNotBlank()) {
            val parts = mutableListOf<String>()
            if (user.isNotBlank()) parts.add("账号: $user")
            if (nat.isNotBlank()) parts.add("NAT: $nat")
            if (localIpv6.isNotBlank()) parts.add("IPv6 直连候选")
            parts.add(server)
            tvAccountMeta.text = parts.joinToString(" · ")
        }

        if (running) {
            btnToggleRun.setBackgroundResource(R.drawable.bg_btn_danger)
            btnToggleRun.text = "停止 MeshLink"
        } else {
            btnToggleRun.setBackgroundResource(R.drawable.bg_btn_primary)
            btnToggleRun.text = "启动 MeshLink"
        }

        val entries = stateObj.optJSONArray("entries") ?: JSONArray()
        renderEntries(entries)

        val peers = stateObj.optJSONArray("peers") ?: JSONArray()
        renderPeers(peers)

        val logs = stateObj.optJSONArray("logs")
        if (logs != null && logs.length() > 0) {
            val sb = StringBuilder()
            for (i in 0 until logs.length()) {
                if (i > 0) sb.append('\n')
                sb.append(logs.optString(i))
            }
            tvLogs.text = sb.toString()
        } else {
            tvLogs.text = "暂无日志"
        }
    }

    private fun updateStatusBadge(state: String, connected: Boolean) {
        when {
            connected -> {
                tvStatusBadge.text = "已连接"
                tvStatusBadge.setBackgroundResource(R.drawable.bg_pill_green)
                tvStatusBadge.setTextColor(ContextCompat.getColor(this, R.color.status_green))
                tvSubtitle.text = "前台服务运行中 · 退后台需允许自启动"
            }
            state == "connecting" -> {
                tvStatusBadge.text = "连接中"
                tvStatusBadge.setBackgroundResource(R.drawable.bg_pill_amber)
                tvStatusBadge.setTextColor(ContextCompat.getColor(this, R.color.status_amber))
                tvSubtitle.text = "正在建立信令与 P2P 隧道..."
            }
            state == "error" || state == "revoked" -> {
                tvStatusBadge.text = "异常"
                tvStatusBadge.setBackgroundResource(R.drawable.bg_pill_red)
                tvStatusBadge.setTextColor(ContextCompat.getColor(this, R.color.status_red))
                tvSubtitle.text = "连接已中断"
            }
            else -> {
                tvStatusBadge.text = "未启动"
                tvStatusBadge.setBackgroundResource(R.drawable.bg_pill_gray)
                tvStatusBadge.setTextColor(ContextCompat.getColor(this, R.color.status_gray))
                tvSubtitle.text = "P2P 组网与本地端口转发"
            }
        }
    }

    private fun renderEntries(entries: JSONArray) {
        val count = entries.length()
        tvEntryCount.text = "$count 个"
        tvEntriesEmpty.visibility = if (count == 0) View.VISIBLE else View.GONE
        listEntries.removeAllViews()

        val inflater = LayoutInflater.from(this)
        for (i in 0 until count) {
            val e = entries.optJSONObject(i) ?: continue
            val view = inflater.inflate(R.layout.item_entry, listEntries, false)
            val service = e.optString("service", "tcp").uppercase(Locale.US)
            val targetName = e.optString("target_device_name", "")
            val localAddr = e.optString("local_addr", "")
            val mode = e.optString("mode", "idle")
            val rtt = e.optInt("rtt_ms", 0)
            val online = e.optBoolean("online", false)

            view.findViewById<TextView>(R.id.tvServiceTag).text = service
            view.findViewById<TextView>(R.id.tvTargetName).text =
                targetName.ifBlank { e.optString("target_device_id", "") }
            view.findViewById<TextView>(R.id.tvLocalAddr).text = localAddr

            val tvMode = view.findViewById<TextView>(R.id.tvLinkMode)
            applyModeBadge(tvMode, mode, rtt, online)

            val copyClick = View.OnClickListener {
                val hint = if (service == "RDP") {
                    "已复制 $localAddr，可直接粘贴到 Windows App"
                } else {
                    "已复制本机地址: $localAddr"
                }
                copyText("MeshLink入口", localAddr, hint)
            }
            view.setOnClickListener(copyClick)
            view.findViewById<View>(R.id.btnCopyAddr).setOnClickListener(copyClick)
            listEntries.addView(view)
        }
    }

    private fun renderPeers(peers: JSONArray) {
        val count = peers.length()
        var onlineCount = 0
        for (i in 0 until count) {
            if (peers.optJSONObject(i)?.optBoolean("online", false) == true) {
                onlineCount++
            }
        }
        tvPeerCount.text = "$onlineCount/$count 在线"
        tvPeersEmpty.visibility = if (count == 0) View.VISIBLE else View.GONE
        listPeers.removeAllViews()

        val nowSec = System.currentTimeMillis() / 1000L
        val inflater = LayoutInflater.from(this)
        for (i in 0 until count) {
            val p = peers.optJSONObject(i) ?: continue
            val view = inflater.inflate(R.layout.item_peer, listPeers, false)
            val name = p.optString("name", p.optString("id", ""))
            val osName = p.optString("os", "")
            val arch = p.optString("arch", "")
            val online = p.optBoolean("online", false)
            val mode = p.optString("mode", "idle")
            val rtt = p.optInt("rtt_ms", 0)
            val since = p.optLong("connected_since", 0L)
            val remoteIpv6 = p.optString("remote_ipv6", "")

            view.findViewById<TextView>(R.id.tvPeerName).text = name
            val subParts = mutableListOf<String>()
            if (osName.isNotBlank()) {
                subParts.add(if (arch.isNotBlank()) "$osName/$arch" else osName)
            }
            if (online && since > 0L && (mode == "p2p" || mode == "relay")) {
                val elapsed = (nowSec - since).coerceAtLeast(0L)
                subParts.add("已稳连 ${formatDuration(elapsed)}")
            } else if (!online) {
                subParts.add("离线")
            }
            if (online && remoteIpv6.isNotBlank()) subParts.add("IPv6")
            view.findViewById<TextView>(R.id.tvPeerSub).text = subParts.joinToString(" · ")

            val tvMode = view.findViewById<TextView>(R.id.tvPeerMode)
            applyModeBadge(tvMode, mode, rtt, online)
            listPeers.addView(view)
        }
    }

    private fun applyModeBadge(tv: TextView, mode: String, rttMs: Int, online: Boolean) {
        val rttSuffix = if (rttMs > 0) " ${rttMs}ms" else ""
        when {
            !online -> {
                tv.text = "离线"
                tv.setBackgroundResource(R.drawable.bg_pill_gray)
                tv.setTextColor(ContextCompat.getColor(this, R.color.status_gray))
            }
            mode == "p2p" -> {
                tv.text = "P2P$rttSuffix"
                tv.setBackgroundResource(R.drawable.bg_pill_green)
                tv.setTextColor(ContextCompat.getColor(this, R.color.status_green))
            }
            mode == "relay" -> {
                tv.text = "中继$rttSuffix"
                tv.setBackgroundResource(R.drawable.bg_pill_amber)
                tv.setTextColor(ContextCompat.getColor(this, R.color.status_amber))
            }
            mode == "connecting" -> {
                tv.text = "打洞中"
                tv.setBackgroundResource(R.drawable.bg_pill_amber)
                tv.setTextColor(ContextCompat.getColor(this, R.color.status_amber))
            }
            else -> {
                tv.text = "就绪"
                tv.setBackgroundResource(R.drawable.bg_pill_gray)
                tv.setTextColor(ContextCompat.getColor(this, R.color.status_gray))
            }
        }
    }

    private fun formatDuration(sec: Long): String {
        val d = sec / 86400
        val h = (sec % 86400) / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return when {
            d > 0 -> "${d}天${h}小时"
            h > 0 -> "${h}小时${m}分"
            m > 0 -> "${m}分${s}秒"
            else -> "${s}秒"
        }
    }

    private fun requestNotifPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                ActivityCompat.requestPermissions(
                    this,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQ_NOTIF_PERM
                )
            }
        }
    }

    private fun showBackgroundSettings() {
        val options = mutableListOf<String>()
        val actions = mutableListOf<() -> Unit>()
        options += "关闭电池优化"
        actions += {
            try {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (_: Exception) {
                toast("请在系统设置中将 MeshLink 设为「无限制」后台运行")
            }
        }

        val autoStartIntents = autoStartSettingsIntents()
        if (autoStartIntents.isNotEmpty()) {
            options += "允许系统自启动"
            actions += { openFirstAvailable(autoStartIntents) }
        }

        options += "应用后台运行设置"
        actions += {
            openFirstAvailable(
                listOf(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            )
        }

        AlertDialog.Builder(this)
            .setTitle("保持后台连接")
            .setItems(options.toTypedArray()) { _, which -> actions[which]() }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun openFirstAvailable(intents: List<Intent>) {
        for (intent in intents) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { startActivity(intent) }.isSuccess) return
        }
        toast("请手动在系统设置中允许 MeshLink 自启动和后台运行")
    }

    private fun autoStartSettingsIntents(): List<Intent> {
        val manufacturer = Build.MANUFACTURER?.lowercase(Locale.US).orEmpty()
        val candidates = mutableListOf<Intent>()
        when {
            manufacturer.contains("oppo") || manufacturer.contains("oneplus") || manufacturer.contains("realme") -> {
                candidates += Intent("com.coloros.safecenter.permission.START_ACTIVITY")
                candidates += Intent("com.oppo.safe.permission.START_ACTIVITY")
                candidates += Intent("com.coloros.safecenter.permission.AppPermissionActivity")
                candidates += Intent("com.oppo.permission.safe.auto_start")
                candidates += componentIntent(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.permission.startup.StartupAppListActivity"
                )
                candidates += componentIntent(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.permission.startupapp.StartupAppListActivity"
                )
                candidates += componentIntent(
                    "com.oplus.safecenter",
                    "com.oplus.safecenter.permission.startup.StartupAppListActivity"
                )
                candidates += componentIntent(
                    "com.oplus.appdetail",
                    "com.oplus.appdetail.opluspermission.autostart.AutoStartActivity"
                )
            }
            manufacturer.contains("xiaomi") || manufacturer.contains("redmi") || manufacturer.contains("poco") -> {
                candidates += Intent("miui.intent.action.POWER_HIDE_MODE_APP_LIST")
                candidates += Intent("miui.intent.action.LAB_SECURITY_CENTER")
                candidates += Intent("com.miui.securitycenter.MainActivity")
            }
            manufacturer.contains("huawei") || manufacturer.contains("honor") -> {
                candidates += Intent("com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity")
                candidates += Intent("com.huawei.systemmanager.action.STARTUP_MANAGER")
            }
            manufacturer.contains("vivo") || manufacturer.contains("iqoo") -> {
                candidates += Intent("com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity")
                candidates += Intent("com.vivo.permissionmanager.action.BACKGROUND_START_ACTIVITY")
                candidates += Intent("com.iqoo.secure.ui.phoneoptimize.BgStartControllActivity")
            }
            manufacturer.contains("samsung") -> {
                candidates += Intent("com.samsung.android.lool.action.BOOT")
                candidates += Intent("com.samsung.android.sm.ui.battery.BatteryActivity")
            }
        }
        if (manufacturer.isBlank()) {
            candidates += Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        }
        return candidates
    }

    private fun componentIntent(packageName: String, className: String): Intent {
        return Intent().setComponent(ComponentName(packageName, className))
    }

    private fun copyText(label: String, text: String, successToast: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        toast(successToast)
    }

    private fun showError(msg: String) {
        tvErrorBanner.text = msg
        tvErrorBanner.visibility = View.VISIBLE
    }

    private fun clearError() {
        tvErrorBanner.text = ""
        tvErrorBanner.visibility = View.GONE
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
