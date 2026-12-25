package app.mastervpn.vpn

import android.content.Context
import android.content.Intent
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
 * return `false` for one that is not installed. A missing one is left out. With
 * no app on the list of those allowed, Android would give the VPN to every app,
 * so that fails.
 */
internal fun setApart(
    apps: AppRules,
    allow: (String) -> Boolean,
    disallow: (String) -> Boolean,
) {
    when (apps.mode) {
        AppMode.DIRECT -> apps.packages.forEach { disallow(it) }
        AppMode.TUNNEL_ONLY -> if (apps.packages.count(allow) == 0) throw AppsMissing()
    }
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
