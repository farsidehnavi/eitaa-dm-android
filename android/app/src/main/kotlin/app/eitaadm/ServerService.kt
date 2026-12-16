package app.eitaadm

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.io.File

/** Keeps the Python dashboard server alive while the app is in the background. */
class ServerService : Service() {
    private var wake: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") {
            wake?.release()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            android.os.Process.killProcess(android.os.Process.myPid())
            return START_NOT_STICKY
        }
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel("server", "سرور داشبورد", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, notification)
        }
        if (wake == null) {
            wake = (getSystemService(POWER_SERVICE) as PowerManager)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "eitaadm:server")
                .apply { setReferenceCounted(false); acquire() }
        }
        startPythonOnce()
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, ServerService::class.java).setAction("STOP"), PendingIntent.FLAG_IMMUTABLE)
        @Suppress("DEPRECATION")
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "server") else Notification.Builder(this)
        return builder
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("ایتا دی‌ام در حال اجراست")
            .setContentText("برای باز کردن داشبورد لمس کنید")
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(Icon.createWithResource(this, R.drawable.ic_stat), "خروج", stop).build())
            .build()
    }

    private fun startPythonOnce() {
        if (started) return
        started = true
        Thread {
            try {
                if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
                val web = File(filesDir, "web").apply { mkdirs() }
                assets.open("web/index.html").use { input ->
                    File(web, "index.html").outputStream().use { input.copyTo(it) }
                }
                val data = File(filesDir, "data").apply { mkdirs() }
                File(filesDir, "server-error.txt").delete()
                Python.getInstance().getModule("android_entry")
                    .callAttr("start", data.absolutePath, web.absolutePath, Config.password(applicationContext), Config.PORT)
            } catch (e: Throwable) {
                Log.e("EitaaDM", "server failed to start", e)
                File(filesDir, "server-error.txt").writeText(e.stackTraceToString())
                started = false
            }
        }.start()
    }

    override fun onDestroy() {
        wake?.release()
        super.onDestroy()
    }

    companion object {
        @Volatile
        var started = false
    }
}
