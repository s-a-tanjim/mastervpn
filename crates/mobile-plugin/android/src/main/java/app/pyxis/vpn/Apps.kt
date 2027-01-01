package app.pyxis.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import java.io.ByteArrayOutputStream
import org.json.JSONArray
import org.json.JSONObject

/** `AppMode` of `crates/core/src/app_rules.rs`. */
internal enum class AppMode(val text: String) {
    /** The chosen apps stay out of the VPN. */
    DIRECT("direct"),

    /** The chosen apps alone use the VPN. */
    TUNNEL_ONLY("tunnelOnly"),
}

/** `PackageRules` of the same file. */
internal data class AppRules(val mode: AppMode, val packages: List<String>) {
    companion object {
        fun parse(json: JSONObject): AppRules {
            val mode = json.getString("mode")
            return AppRules(
                AppMode.entries.first { it.text == mode },
                json.getJSONArray("packages").texts(),
            )
        }
    }
}

/** None of the apps that alone would use the VPN is installed. */
internal class AppsMissing : Exception("None of the chosen apps is installed")

/**
 * Hands each package to the builder's list for its mode; [allow] and [disallow]
 * return `false` for one that is not installed, or that Android does not show
 * to this app. Such a one is left out, and so is [own], this app. With no app on
 * the list of those allowed, Android would give the VPN to every app, so that
 * fails. Returns how many were left out.
 */
internal fun setApart(
    apps: AppRules,
    own: String,
    allow: (String) -> Boolean,
    disallow: (String) -> Boolean,
): Int {
    val others = apps.packages.filter { it != own }
    val set =
        when (apps.mode) {
            AppMode.DIRECT -> others.count(disallow)
            AppMode.TUNNEL_ONLY -> others.count(allow).also { if (it == 0) throw AppsMissing() }
        }
    return apps.packages.size - set
}

/** The apps in the launcher but this one, as `LauncherApp`s of Rust. */
// The replacement for the flags needs a newer Android.
@Suppress("DEPRECATION")
internal fun appsInLauncher(context: Context): String {
    val packages = context.packageManager
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val apps = JSONArray()
    packages
        .queryIntentActivities(launcher, 0)
        .map { it.activityInfo.applicationInfo }
        .distinctBy { it.packageName }
        .filter { it.packageName != context.packageName }
        .forEach {
            val name = it.loadLabel(packages).toString()
            apps.put(JSONObject().put("id", it.packageName).put("name", name))
        }
    return apps.toString()
}

/** Of an icon in pixels: enough for 24 dp on the densest screens. */
private const val ICON_SIZE = 96

/** An app's icon as a PNG, `null` for one that Android does not show to this app. */
internal fun iconOf(context: Context, app: String): ByteArray? {
    val icon =
        try {
            context.packageManager.getApplicationIcon(app)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
    val image = Bitmap.createBitmap(ICON_SIZE, ICON_SIZE, Bitmap.Config.ARGB_8888)
    try {
        icon.setBounds(0, 0, ICON_SIZE, ICON_SIZE)
        icon.draw(Canvas(image))
        return ByteArrayOutputStream()
            .also { image.compress(Bitmap.CompressFormat.PNG, 100, it) }
            .toByteArray()
    } finally {
        image.recycle()
    }
}
