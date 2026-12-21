package app.eitaadm

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ContentValues
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.provider.Settings
import android.text.TextUtils
import android.util.Base64
import android.webkit.HttpAuthHandler
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

class MainActivity : Activity() {
    private lateinit var web: WebView
    private var fileCallback: ValueCallback<Array<Uri>>? = null

    // files shared to this app from other apps: id -> (content uri, mime type)
    private val shared = ConcurrentHashMap<Int, Pair<Uri, String>>()
    private var nextShareId = 1
    private var pendingShare: String? = null   // JSON for window.onShared in the page
    private var pageReady = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web = WebView(this)
        setContentView(web)

        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)

        val service = Intent(this, ServerService::class.java)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(service) else startService(service)

        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.webViewClient = object : WebViewClient() {
            override fun onReceivedHttpAuthRequest(view: WebView, handler: HttpAuthHandler, host: String, realm: String) {
                handler.proceed("app", Config.password(this@MainActivity))
            }

            override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                pageReady = false
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (url.startsWith("http://127.0.0.1:${Config.PORT}")) {
                    pageReady = true
                    deliverShare()
                }
            }

            /** The page fetches a shared file from /__shared/<id>; we stream it straight from the sharing app. */
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                val path = request.url.path ?: return null
                if (!path.startsWith("/__shared/")) return null
                val (uri, mime) = shared[path.removePrefix("/__shared/").toIntOrNull() ?: return null] ?: return null
                return try {
                    val stream = contentResolver.openInputStream(uri) ?: return null
                    WebResourceResponse(mime, null, 200, "OK", mapOf("Cache-Control" to "no-store"), stream)
                } catch (e: Exception) {
                    null
                }
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                view: WebView, callback: ValueCallback<Array<Uri>>, params: FileChooserParams
            ): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = callback
                val intent = Intent(Intent.ACTION_GET_CONTENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    putExtra(Intent.EXTRA_ALLOW_MULTIPLE, params.mode == FileChooserParams.MODE_OPEN_MULTIPLE)
                    val mimes = params.acceptTypes.filter { it.contains("/") }
                    if (mimes.isNotEmpty()) putExtra(Intent.EXTRA_MIME_TYPES, mimes.toTypedArray())
                }
                startActivityForResult(intent, FILE_REQUEST)
                return true
            }
        }
        web.setDownloadListener { url, _, disposition, mime, _ -> saveDownload(url, disposition, mime) }

        web.loadData("<html><body dir='rtl' style='font-family:sans-serif;padding:24px'>در حال راه‌اندازی...</body></html>", "text/html", "utf-8")
        Thread { waitForServerThenLoad() }.start()
        askBatteryOptimization()
        handleShareIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
    }

    private fun displayName(uri: Uri): String? = try {
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            val col = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (c.moveToFirst() && col >= 0) c.getString(col) else null
        }
    } catch (e: Exception) {
        null
    }

    /** Something was shared to us (a voice note, photo, video, file or text): hand it to the page. */
    private fun handleShareIntent(i: Intent?) {
        if (i == null || i.action != Intent.ACTION_SEND) return
        @Suppress("DEPRECATION")
        val uri: Uri? = if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                        else i.getParcelableExtra(Intent.EXTRA_STREAM)
        val json = JSONObject()
        if (uri == null) {
            val text = i.getStringExtra(Intent.EXTRA_TEXT)
            if (text.isNullOrBlank()) return
            json.put("text", text)
        } else {
            val mime = contentResolver.getType(uri) ?: i.type ?: "application/octet-stream"
            val id = nextShareId++
            shared[id] = uri to mime
            json.put("id", id).put("name", displayName(uri) ?: "file").put("mime", mime)
        }
        i.action = null   // so a rotation or recreate does not handle the same share twice
        pendingShare = json.toString()
        deliverShare()
    }

    private fun deliverShare() {
        val json = pendingShare ?: return
        if (!pageReady) return   // delivered from onPageFinished once the dashboard has loaded
        pendingShare = null
        web.evaluateJavascript("window.onShared && window.onShared($json)", null)
    }

    private fun waitForServerThenLoad() {
        val end = System.currentTimeMillis() + 120_000
        while (System.currentTimeMillis() < end) {
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", Config.PORT), 300) }
                runOnUiThread { web.loadUrl("http://127.0.0.1:${Config.PORT}/") }
                return
            } catch (_: Exception) {
                Thread.sleep(500)
            }
        }
        val error = File(filesDir, "server-error.txt").takeIf { it.exists() }?.readText() ?: "سرور راه‌اندازی نشد."
        runOnUiThread {
            web.loadData("<pre>" + TextUtils.htmlEncode(error) + "</pre>", "text/html", "utf-8")
        }
    }

    private fun saveDownload(url: String, disposition: String?, mime: String?) {
        Thread {
            try {
                val name = URLUtil.guessFileName(url, disposition, mime)
                val conn = URL(url).openConnection() as HttpURLConnection
                val auth = Base64.encodeToString("app:${Config.password(this)}".toByteArray(), Base64.NO_WRAP)
                conn.setRequestProperty("Authorization", "Basic $auth")
                conn.connect()
                conn.inputStream.use { input ->
                    if (Build.VERSION.SDK_INT >= 29) {
                        val values = ContentValues().apply {
                            put(MediaStore.Downloads.DISPLAY_NAME, name)
                            put(MediaStore.Downloads.MIME_TYPE, mime ?: "application/octet-stream")
                            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/EitaaDM")
                        }
                        val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                            ?: throw RuntimeException("cannot create the file")
                        contentResolver.openOutputStream(uri)!!.use { input.copyTo(it) }
                    } else {
                        val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)!!
                        File(dir, name).outputStream().use { input.copyTo(it) }
                    }
                }
                runOnUiThread { Toast.makeText(this, "ذخیره شد: $name", Toast.LENGTH_SHORT).show() }
            } catch (e: Exception) {
                runOnUiThread { Toast.makeText(this, "دانلود ناموفق بود: ${e.message}", Toast.LENGTH_LONG).show() }
            }
        }.start()
    }

    private fun askBatteryOptimization() {
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        val prefs = getSharedPreferences("cfg", MODE_PRIVATE)
        if (pm.isIgnoringBatteryOptimizations(packageName) || prefs.getBoolean("asked_battery", false)) return
        prefs.edit().putBoolean("asked_battery", true).apply()
        AlertDialog.Builder(this)
            .setTitle("ادامه‌ی ارسال در پس‌زمینه")
            .setMessage("ممکن است اندروید هنگام یک ارسال طولانی برنامه را متوقف کند. اجازه می‌دهید در پس‌زمینه اجرا شود؟")
            .setPositiveButton("اجازه می‌دهم") { _, _ ->
                startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
            }
            .setNegativeButton("فعلاً نه", null)
            .show()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == FILE_REQUEST) {
            fileCallback?.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(resultCode, data))
            fileCallback = null
        } else {
            @Suppress("DEPRECATION")
            super.onActivityResult(requestCode, resultCode, data)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (web.canGoBack()) web.goBack() else moveTaskToBack(true)
    }

    companion object {
        private const val FILE_REQUEST = 42
    }
}
