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
import android.os.SystemClock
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
            val intent = Intent(context, MeshLinkService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, MeshLinkService::class.java).apply {
                action = ACTION_STOP
            }
            try {
                context.startService(intent)
            } catch (_: Exception) {
                Mobile.stop()
            }
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var monitorJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkId: String? = null
    private var lastNotifyMs: Long = 0L

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngineAndSelf()
                return START_NOT_STICKY
            }
            else -> {
                enterForeground("正在启动 MeshLink...")
                startEngine()
                return START_STICKY
            }
        }
    }

    private fun enterForeground(statusText: String) {
        val notif = buildNotification(statusText)
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, notif, fgType)
    }

    private fun startEngine() {
        registerNetworkWatcher()
        val cfg = configPath(this)
        serviceScope.launch {
            try {
                Mobile.start(cfg)
                startMonitorLoop()
            } catch (_: Exception) {
                stopEngineAndSelf()
            }
        }
    }

    private fun startMonitorLoop() {
        monitorJob?.cancel()
        monitorJob = serviceScope.launch {
            var lastText = ""
            while (isActive) {
                if (!Mobile.isRunning()) {
                    stopEngineAndSelf()
                    break
                }
                val text = buildStatusLine()
                if (text != lastText) {
                    lastText = text
                    updateNotification(text)
                }
                delay(3000L)
            }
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
        monitorJob?.cancel()
        monitorJob = null
        unregisterNetworkWatcher()
        serviceScope.launch {
            try {
                Mobile.stop()
            } catch (_: Exception) {
            }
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
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(0, "停止", stopPi)
            .build()
    }

    private fun updateNotification(contentText: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(contentText))
    }

    override fun onDestroy() {
        monitorJob?.cancel()
        unregisterNetworkWatcher()
        serviceScope.cancel()
        super.onDestroy()
    }
}
