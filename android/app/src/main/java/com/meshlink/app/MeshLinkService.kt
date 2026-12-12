package com.meshlink.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.meshlink.core.mobile.Mobile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File

class MeshLinkService : Service() {

    companion object {
        const val ACTION_START = "com.meshlink.app.action.START"
        const val ACTION_STOP = "com.meshlink.app.action.STOP"
        private const val CHANNEL_ID = "meshlink_service"
        private const val NOTIF_ID = 1001

        fun configPath(context: Context): String {
            return File(context.filesDir, "p2p-config.json").absolutePath
        }

        fun start(context: Context) {
            MeshLinkPreferences.setAutoConnect(context, true)
            val intent = Intent(context, MeshLinkService::class.java).apply {
                action = ACTION_START
            }
            runCatching { ContextCompat.startForegroundService(context, intent) }
                .onFailure { Log.e("MeshLinkService", "start foreground service failed", it) }
        }

        fun stop(context: Context) {
            MeshLinkPreferences.setAutoConnect(context, false)
            val intent = Intent(context, MeshLinkService::class.java).apply {
                action = ACTION_STOP
            }
            try {
                context.startService(intent)
            } catch (_: Exception) {
                Thread({ runCatching { Mobile.stop() } }, "MeshLinkStop").start()
            }
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var engineJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkId: String? = null
    private var lastNotifyMs: Long = 0L
    private var wakeLock: PowerManager.WakeLock? = null
    private var stopping = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Log.i("MeshLinkService", "service created")
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                MeshLinkPreferences.setAutoConnect(this, false)
                enterForeground("正在停止 MeshLink...")
                stopEngineAndSelf()
                return START_NOT_STICKY
            }
            else -> {
                stopping = false
                if (!MeshLinkPreferences.autoConnect(this)) {
                    enterForeground("MeshLink 未启用")
                    stopSelf()
                    return START_NOT_STICKY
                }
                enterForeground("正在启动 MeshLink...")
                acquireWakeLock()
                startEngine()
                return START_STICKY
            }
        }
    }

    private fun enterForeground(statusText: String) {
        val notif = buildNotification(statusText)
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            }
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, notif, fgType)
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        wakeLock = runCatching {
            pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MeshLink:P2P").apply {
                setReferenceCounted(false)
                acquire()
            }
        }.getOrNull()
    }

    private fun releaseWakeLock() {
        wakeLock?.let { lock ->
            if (lock.isHeld) lock.release()
        }
        wakeLock = null
    }

    private fun startEngine() {
        if (engineJob?.isActive == true) return
        if (!MeshLinkPreferences.hasBinding(this)) {
            MeshLinkPreferences.setAutoConnect(this, false)
            stopEngineAndSelf()
            return
        }
        registerNetworkWatcher()
        val cfg = configPath(this)
        engineJob = serviceScope.launch {
            var retryDelayMs = 3000L
            while (isActive && MeshLinkPreferences.autoConnect(this@MeshLinkService)) {
                val started = try {
                    Mobile.start(cfg)
                    Mobile.isRunning()
                } catch (error: Exception) {
                    Log.e("MeshLinkService", "engine start failed", error)
                    false
                }
                if (started) {
                    Log.i("MeshLinkService", "engine started")
                    retryDelayMs = 3000L
                    var lastNotification = ""
                    while (isActive && Mobile.isRunning() &&
                        MeshLinkPreferences.autoConnect(this@MeshLinkService)
                    ) {
                        val status = buildStatusLine()
                        if (status != lastNotification) {
                            lastNotification = status
                            updateNotification(status)
                        }
                        delay(3000L)
                    }
                }
                if (!isActive || !MeshLinkPreferences.autoConnect(this@MeshLinkService)) break
                val state = runCatching { JSONObject(Mobile.getStateJSON()).optString("state") }
                    .getOrDefault("error")
                if (state == "revoked" || !MeshLinkPreferences.hasBinding(this@MeshLinkService)) {
                    MeshLinkPreferences.setAutoConnect(this@MeshLinkService, false)
                    break
                }
                updateNotification("连接中断，${retryDelayMs / 1000L} 秒后自动恢复...")
                Log.w("MeshLinkService", "engine stopped; retrying in ${retryDelayMs}ms")
                delay(retryDelayMs)
                retryDelayMs = (retryDelayMs * 2).coerceAtMost(30000L)
            }
            stopEngineAndSelf()
        }
    }

    private fun buildStatusLine(): String {
        return try {
            val obj = JSONObject(Mobile.getStateJSON())
            val connected = obj.optBoolean("connected", false)
            val entries = obj.optJSONArray("entries")
            val entryCount = entries?.length() ?: 0
            if (!connected) {
                "正在连接服务器..."
            } else if (entryCount > 0) {
                var p2pCount = 0
                for (i in 0 until entryCount) {
                    if (entries?.optJSONObject(i)?.optString("mode") == "p2p") {
                        p2pCount++
                    }
                }
                if (p2pCount > 0) {
                    "已连接 · $entryCount 个本机入口 (P2P 直连)"
                } else {
                    "已连接 · $entryCount 个本机入口"
                }
            } else {
                "已连接 · 后台保活运行中"
            }
        } catch (_: Exception) {
            "运行中"
        }
    }

    private fun stopEngineAndSelf() {
        if (stopping) return
        stopping = true
        engineJob?.cancel()
        engineJob = null
        unregisterNetworkWatcher()
        releaseWakeLock()
        serviceScope.launch {
            try {
                Mobile.stop()
            } catch (_: Exception) {
            }
            Log.i("MeshLinkService", "engine stopped")
            ServiceCompat.stopForeground(this@MeshLinkService, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val netId = network.toString()
                val prev = lastNetworkId
                lastNetworkId = netId
                if (prev != null && prev != netId && Mobile.isRunning()) {
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastNotifyMs > 2000L) {
                        lastNotifyMs = now
                        Mobile.notifyNetworkChanged()
                    }
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "MeshLink 连接保活",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "保持 MeshLink P2P 与端口转发在后台稳定运行"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, MeshLinkService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif_mesh)
            .setContentTitle("MeshLink")
            .setContentText(contentText)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(openPi)
            .addAction(0, "停止", stopPi)
            .build()
    }

    private fun updateNotification(contentText: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(contentText))
    }

    override fun onDestroy() {
        Log.i("MeshLinkService", "service destroyed")
        engineJob?.cancel()
        unregisterNetworkWatcher()
        releaseWakeLock()
        serviceScope.cancel()
        Thread({ runCatching { Mobile.stop() } }, "MeshLinkShutdown").start()
        super.onDestroy()
    }
}
