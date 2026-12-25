package app.mastervpn.vpn

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.util.Log
import java.security.KeyStore

/**
 * Everything that crosses between Kotlin and Rust (`crates/mobile/src/android`).
 * Rust calls the plain methods by name on threads of its own, never the main
 * one; an exception becomes an error there. The `external` ones are Rust's.
 */
object NativeBridge {
    /** [establish] without the user's permission for a VPN. */
    private const val NOT_PERMITTED = -1

    /** [establish] for chosen apps alone, none of which is installed. */
    private const val APPS_MISSING = -2

    @Volatile
    private var attached = false

    /** Rust's library is loaded: it is what made the plugin that calls this. */
    fun connect() {
        attach()
        attached = true
    }

    @JvmStatic private external fun attach()
    @JvmStatic private external fun vpnRevoked()
    @JvmStatic private external fun networkChanged()
    @JvmStatic private external fun activityStarted()
    @JvmStatic private external fun activitiesHidden()

    /** The process can run without a window, and then without Rust's library. */
    private inline fun tell(notice: () -> Unit) {
        if (attached) notice()
    }

    internal fun tellVpnRevoked() = tell { vpnRevoked() }
    internal fun tellNetworkChanged() = tell { networkChanged() }
    internal fun tellActivityStarted() = tell { activityStarted() }
    internal fun tellActivitiesHidden() = tell { activitiesHidden() }

    @JvmStatic
    fun permitted(): Boolean = VpnService.prepare(ProcessStart.context) == null

    /** The TUN's descriptor, which is the caller's to close, or a negative number. */
    @JvmStatic
    fun establish(settings: String): Int {
        if (!permitted()) return NOT_PERMITTED
        return try {
            MasterVpnService.establish(ProcessStart.context, settings) ?: NOT_PERMITTED
        } catch (_: AppsMissing) {
            APPS_MISSING
        }
    }

    @JvmStatic
    fun protect(socket: Int): Boolean = MasterVpnService.keepOut(socket)

    /** What [establish] was given, while it is in force. */
    @JvmStatic
    fun applied(): String? = MasterVpnService.applied()

    @JvmStatic
    fun release() = MasterVpnService.release()

    @JvmStatic
    fun showConnected(connected: Boolean) = MasterVpnService.showConnected(connected)

    @JvmStatic
    fun underlying(): String = Networks.underlying().toJson()

    @JvmStatic
    fun systemAuthorities(): String =
        pemOfSystemAuthorities(KeyStore.getInstance("AndroidCAStore").apply { load(null) })

    @JvmStatic
    fun hasActivity(): Boolean = ProcessStart.hasActivity()

    /** Wipes [plain]. */
    @JvmStatic
    fun seal(context: ByteArray, plain: ByteArray): ByteArray =
        try {
            Vault.seal(context, plain)
        } finally {
            plain.fill(0)
        }

    /** The caller wipes the result. */
    @JvmStatic
    fun open(context: ByteArray, sealed: ByteArray): ByteArray = Vault.open(context, sealed)

    @JvmStatic
    fun launcherApps(): String = appsInLauncher(ProcessStart.context)

    @JvmStatic
    fun openInBrowser(url: String): Boolean {
        val address = Uri.parse(url)
        if (address.scheme != "https" || address.host.isNullOrEmpty()) return false
        val view =
            Intent(Intent.ACTION_VIEW, address)
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            ProcessStart.context.startActivity(view)
            true
        } catch (error: RuntimeException) {
            // No browser. The address can be a sign-in page: not logged.
            Log.w("MasterVPN", "No app opens web addresses: ${error.javaClass.simpleName}")
            false
        }
    }
}
