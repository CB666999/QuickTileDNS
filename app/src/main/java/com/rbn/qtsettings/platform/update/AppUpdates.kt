package com.rbn.qtsettings.platform.update

import android.app.Notification
import cc.skysparkle.sparkledns.commitChecked
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.ReleaseSource
import cc.skysparkle.sparkledns.TransferGuard
import com.rbn.qtsettings.BuildConfig
import com.rbn.qtsettings.MainActivity
import com.rbn.qtsettings.R
import java.io.File
import java.util.concurrent.TimeUnit

@Suppress("DEPRECATION")
internal class AppUpdates(
    private val app: Context,
    val repository: String = BuildConfig.UPDATE_REPOSITORY
) {
    val sourceAvailable get() = ReleaseSource.isValidRepository(repository)
    val publicSource get() = repository.equals(PUBLIC_REPOSITORY, ignoreCase = true)
    private val prefs = app.getSharedPreferences("private_updates", Context.MODE_PRIVATE)
    private val pm = app.packageManager
    private val flags = PackageManager.GET_SIGNING_CERTIFICATES
    private val installed = pm.getPackageInfo(app.packageName, flags)
    val version get() = installed.versionName.orEmpty()
    val configured get() = sourceAvailable && (publicSource ||
        (prefs.getString("repository", null) == repository && prefs.contains("access")))
    // Migrate old opt-in/out choice; new public installs check once per week.
    val weekly get() = prefs.getBoolean("weekly", prefs.getBoolean("daily", publicSource))
    val wifi get() = prefs.getBoolean("wifi", true)
    val last get() = prefs.getLong("checked", 0)
    private fun readRelease(text: String): Release {
        val cert = requireNotNull(installed.signingInfo).apkContentsSigners.single().toByteArray()
        val key = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(cert.inputStream()).publicKey
        return Release.parse(verifiedPayload(text, key))
    }
    val release get() = runCatching { check(configured && prefs.getString("repository", null) == repository); readRelease(prefs.getString("release", null).orEmpty()) }
        .getOrNull()?.takeIf { it.code > installed.longVersionCode }
    val notifications get() = requireNotNull(app.getSystemService(NotificationManager::class.java))
    private val directory get() = File(app.cacheDir, "verified-update")
    val canInstall get() = pm.canRequestPackageInstalls()
    fun permissionIntent() = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:${app.packageName}".toUri())

    fun configure(token: String, weekly: Boolean, wifi: Boolean) {
        require(sourceAvailable)
        check(prefs.commitChecked {
            if (publicSource) {
                require(token.isBlank())
                if (prefs.getString("repository", null) != repository) remove("release").remove("checked")
                putString("repository", repository)
                remove("access")
            } else if (token.isNotBlank()) {
                if (!configured) remove("release").remove("checked")
                putString("repository", repository)
                putString("access", UpdateKey.seal(token.trim(), repository))
            } else require(configured)
            remove("daily").putBoolean("weekly", weekly).putBoolean("wifi", wifi)
        })
        schedule(force = true)
    }

    fun clear() {
        check(prefs.commitChecked { clear(); putBoolean("weekly", false) })
        schedule(force = true)
        notifications.cancel(ID)
        directory.deleteRecursively()
        UpdateKey.clear()
    }

    fun schedule(force: Boolean = false) {
        val scheduler = requireNotNull(app.getSystemService(JobScheduler::class.java))
        if (!weekly || !configured) {
            scheduler.cancel(ID)
            return
        }
        // Do not reset the seven-day timer every time the app process starts.
        if (!force && scheduler.getPendingJob(ID)?.intervalMillis == CHECK_INTERVAL_MS) return
        val network = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        if (wifi) network.addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        val job = JobInfo.Builder(ID, ComponentName(app, UpdateJob::class.java))
            .setPeriodic(CHECK_INTERVAL_MS).setRequiredNetwork(network.build())
            .setRequiresBatteryNotLow(true).setPersisted(true).build()
        check(scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS)
    }

    private fun source(guard: TransferGuard): ReleaseSource {
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        if (wifi && cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) != true)
            error("WLAN erforderlich")
        if (Prefs(app).resolve().url.isBlank()) error("DNS-Anbieter fehlt")
        guard.restrict(wifi)
        check(configured)
        val token = if (publicSource) null else UpdateKey.open(requireNotNull(prefs.getString("access", null)), repository)
        return ReleaseSource(app, repository, token, guard)
    }

    fun checkNow(guard: TransferGuard, background: Boolean): Release? {
        val json = source(guard).metadata()
        val latest = readRelease(json)
        guard.checkActive()
        check(configured)
        check(latest.code >= installed.longVersionCode)
        check(prefs.commitChecked { putString("repository", repository).putString("release", json).putLong("checked", System.currentTimeMillis()) })
        if (latest.code == installed.longVersionCode) {
            notifications.cancel(ID)
            return null
        }
        if (background && weekly && notifications.areNotificationsEnabled()) notifyUpdate(latest)
        return latest
    }

    private fun notifyUpdate(latest: Release) {
        if (android.os.Build.VERSION.SDK_INT >= 33 && app.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val channel = "quicktile-app-updates"
        notifications.createNotificationChannel(NotificationChannel(channel, "App-Updates", NotificationManager.IMPORTANCE_DEFAULT))
        val intent = Intent(app, MainActivity::class.java).setAction(ACTION)
        val open = PendingIntent.getActivity(app, ID, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        notifications.notify(ID, Notification.Builder(app, channel).setSmallIcon(R.drawable.ic_dns_auto)
            .setContentTitle("QuickTile ${latest.version} verfügbar").setContentText("Änderungen ansehen und Update prüfen")
            .setContentIntent(open).setAutoCancel(true).build())
    }

    private fun identity(info: PackageInfo) = Identity(info.packageName, info.longVersionCode,
        requireNotNull(info.versionName), requireNotNull(info.signingInfo).apkContentsSigners.single().toCharsString())

    fun installer(latest: Release, guard: TransferGuard): Intent = synchronized(downloadLock) {
        check(canInstall && latest.code > installed.longVersionCode)
        directory.mkdirs()
        val part = File.createTempFile("download", ".apk", app.cacheDir)
        try {
            source(guard).download(latest.commit, latest.version, part)
            val apk = requireNotNull(pm.getPackageArchiveInfo(part.path, flags))
            latest.verify(part, identity(installed), identity(apk))
            guard.checkActive()
            check(configured)
            val verified = File(directory, "${latest.digest}.apk")
            check(part.renameTo(verified))
            val uri = FileProvider.getUriForFile(app, app.packageName + ".updates", verified)
            Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } finally { part.delete() }
    }

    companion object {
        const val ACTION = "com.rbn.qtsettings.sparkledns.UPDATES"
        const val PUBLIC_REPOSITORY = "CB666999/QuickTileDNS"
        val CHECK_INTERVAL_MS = TimeUnit.DAYS.toMillis(7)
        private const val ID = 4917
        private val downloadLock = Any()
    }
}
