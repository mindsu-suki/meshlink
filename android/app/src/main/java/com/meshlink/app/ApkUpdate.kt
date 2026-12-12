package com.meshlink.app

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.appcompat.app.AlertDialog
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import com.meshlink.core.mobile.Mobile
import java.io.File

internal object ApkUpdate {
    @Synchronized
    @Suppress("DEPRECATION")
    fun fetch(context: Context): File? {
        val directory = File(context.cacheDir, "updates")
        directory.mkdirs()
        val apk = File(directory, "meshlink.apk")
        if (!Mobile.fetchUpdate(MeshLinkService.configPath(context), context.applicationInfo.sourceDir, apk.path)) {
            return null
        }
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val installed = context.packageManager.getPackageInfo(context.packageName, flags)
        val candidate = context.packageManager.getPackageArchiveInfo(apk.path, flags) ?: return null
        if (candidate.packageName != context.packageName) {
            error("更新包与当前应用不匹配")
        }
        if (PackageInfoCompat.getLongVersionCode(candidate) <= PackageInfoCompat.getLongVersionCode(installed)) {
            error("服务端版本不高于当前版本")
        }
        if (signatures(installed).isEmpty() || signatures(candidate) != signatures(installed)) {
            error("更新包签名校验失败，请从控制台下载最新版安装")
        }
        return apk
    }

    @Suppress("DEPRECATION")
    private fun signatures(info: PackageInfo) = if (Build.VERSION.SDK_INT >= 28) {
        info.signingInfo?.apkContentsSigners.orEmpty().toSet()
    } else {
        info.signatures.orEmpty().toSet()
    }

    fun prompt(activity: MainActivity, apk: File) {
        AlertDialog.Builder(activity)
            .setTitle("新版 MeshLink 已下载")
            .setPositiveButton("安装") { _, _ ->
                val intent = if (Build.VERSION.SDK_INT >= 26 && !activity.packageManager.canRequestPackageInstalls()) {
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activity.packageName}"))
                } else {
                    val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.updates", apk)
                    Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                activity.startActivity(intent)
            }
            .setNegativeButton("稍后", null)
            .show()
    }
}
