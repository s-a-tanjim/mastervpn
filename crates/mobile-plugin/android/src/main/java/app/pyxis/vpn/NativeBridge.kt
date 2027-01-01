package app.pyxis.vpn

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.util.Log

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

    /** The app's one, which Tauri loads with its first window. */
    private const val LIBRARY = "pyxis_desktop"

    /** Rust, and with it a controller, is in this process. */
    internal val isAttached: Boolean
        get() = attached

    /** Rust's library is loaded. */
    fun connect() {
        attach()
        attached = true
    }

    @JvmStatic private external fun attach()
    @JvmStatic private external fun vpnRevoked()
    @JvmStatic private external fun networkChanged()
    @JvmStatic private external fun systemStartEnded()

    /** In the app's own crate (`phone/system_start.rs`), which has the profiles. */
    @JvmStatic private external fun systemStarted(directory: String, start: Int): Boolean
    @JvmStatic private external fun activityStarted()
    @JvmStatic private external fun activitiesHidden()

    /** The process can run without a window, and then without Rust's library. */
    private inline fun tell(notice: () -> Unit) {
        if (attached) notice()
    }

    internal fun tellVpnRevoked() = tell { vpnRevoked() }
    internal fun tellNetworkChanged() = tell { networkChanged() }
    internal fun tellSystemStartEnded() = tell { systemStartEnded() }
    internal fun tellActivityStarted() = tell { activityStarted() }
    internal fun tellActivitiesHidden() = tell { activitiesHidden() }

    /**
     * Keeps the chosen profile connected for as long as `start` is held, and
     * says whether the user has to act. Needs no window.
     */
    internal fun connectForSystem(start: Int): Boolean {
        System.loadLibrary(LIBRARY)
        connect()
        // Where Tauri keeps the app's data.
        return systemStarted(ProcessStart.context.dataDir.absolutePath, start)
    }

    @JvmStatic
    fun isHeld(start: Int): Boolean = PyxisService.isHeld(start)

    /** "Block connections without VPN". */
    @JvmStatic
    fun isBlocking(): Boolean = PyxisService.alwaysOn()?.lockdown == true

    @JvmStatic
    fun permitted(): Boolean = VpnService.prepare(ProcessStart.context) == null

    /** The TUN's descriptor, which is the caller's to close, or a negative number. */
    @JvmStatic
    fun establish(settings: String): Int {
        if (!permitted()) return NOT_PERMITTED
        return try {
            PyxisService.establish(ProcessStart.context, settings) ?: NOT_PERMITTED
        } catch (_: AppsMissing) {
            APPS_MISSING
        }
    }

    @JvmStatic
    fun protect(socket: Int): Boolean = PyxisService.keepOut(socket)

    /** What [establish] was given, while it is in force. */
    @JvmStatic
    fun applied(): String? = PyxisService.applied()

    @JvmStatic
    fun release() = PyxisService.release()

    @JvmStatic
    fun show(notice: Int) = PyxisService.show(Notice.of(notice))

    @JvmStatic
    fun underlying(): String =
        Networks.underlying()
            .copy(localNetworkDenied = localNetworkDenied(ProcessStart.context))
            .toJson()

    @JvmStatic
    fun systemAuthorities(): String =
        pemOfSystemAuthorities(authorities())

    /** 0 where Android has an IKEv2 client that this app uses. */
    @JvmStatic
    fun ikev2Support(): Int = SystemVpn.support()

    /** Wipes [secret]. Throws nothing, and answers with a number of [Ikev2Session]. */
    @JvmStatic
    fun startIkev2(session: String, settings: String, secret: ByteArray): Int =
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                SystemVpn.start(session, settings, secret)
            } else {
                Ikev2Session.FAILED
            }
        } finally {
            secret.fill(0)
        }

    @JvmStatic
    fun ikev2State(): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) SystemVpn.state() else null

    /** Fails if the session goes on; its profile then stays. */
    @JvmStatic
    fun stopIkev2() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) SystemVpn.stop()
    }

    @JvmStatic
    fun ikev2LeftBehind(): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) SystemVpn.leftBehind() else null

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
    fun ownPackage(): String = ProcessStart.context.packageName

    /** How many of the chosen apps the VPN in force was made without. */
    @JvmStatic
    fun appsLeftOut(): Int = PyxisService.appsLeftOut()

    @JvmStatic
    fun launcherApps(): String = appsInLauncher(ProcessStart.context)

    @JvmStatic
    fun appIcon(app: String): ByteArray? = iconOf(ProcessStart.context, app)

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
            Log.w("Pyxis", "No app opens web addresses: ${error.javaClass.simpleName}")
            false
        }
    }
}
