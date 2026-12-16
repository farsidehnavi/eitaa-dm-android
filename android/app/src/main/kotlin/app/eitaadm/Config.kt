package app.eitaadm

import android.content.Context
import android.util.Base64
import java.security.SecureRandom

object Config {
    const val PORT = 8099

    /** Random password for the local dashboard, created once. Other apps on the phone cannot guess it. */
    fun password(ctx: Context): String {
        val prefs = ctx.getSharedPreferences("cfg", Context.MODE_PRIVATE)
        prefs.getString("pw", null)?.let { return it }
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        val pw = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        prefs.edit().putString("pw", pw).apply()
        return pw
    }
}
