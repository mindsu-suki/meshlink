package com.meshlink.app

import android.content.Context
import org.json.JSONObject
import java.io.File

internal object MeshLinkPreferences {
    private const val PREFS_NAME = "meshlink"
    private const val KEY_AUTO_CONNECT = "auto_connect"

    fun autoConnect(context: Context): Boolean {
        return context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTO_CONNECT, true)
    }

    fun setAutoConnect(context: Context, enabled: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_AUTO_CONNECT, enabled)
            .apply()
    }

    fun hasBinding(context: Context): Boolean {
        val file = File(MeshLinkService.configPath(context))
        if (!file.isFile) return false
        return runCatching {
            val config = JSONObject(file.readText())
            config.optString("device_id").isNotBlank() &&
                config.optString("device_token").isNotBlank()
        }.getOrDefault(false)
    }
}
