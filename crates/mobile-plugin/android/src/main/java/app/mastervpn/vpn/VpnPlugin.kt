package app.mastervpn.vpn

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.activity.result.ActivityResult
import app.tauri.PermissionState
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

private const val NOTIFICATIONS = "notifications"

/** What needs a window. Only Rust calls it (`crates/mobile-plugin/src/lib.rs`). */
@TauriPlugin(
    permissions = [
        Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = NOTIFICATIONS),
    ],
)
class VpnPlugin(activity: Activity) : Plugin(activity) {
    init {
        // Tauri makes the plugin before the app's setup needs the bridge.
        NativeBridge.connect()
    }

    /** Android's own question, unless the user has answered it with yes. */
    @Command
    fun askToConnect(invoke: Invoke) {
        val question = VpnService.prepare(ProcessStart.context)
        if (question == null) {
            askForNotifications(invoke)
            return
        }
        try {
            startActivityForResult(invoke, question, "connectAnswered")
        } catch (_: ActivityNotFoundException) {
            // A device without VPN support.
            answer(invoke)
        }
    }

    @ActivityCallback
    fun connectAnswered(invoke: Invoke, result: ActivityResult) {
        if (NativeBridge.permitted()) askForNotifications(invoke) else answer(invoke)
    }

    /** Without it the VPN works and Android hides its notification. */
    private fun askForNotifications(invoke: Invoke) {
        val state = getPermissionState(NOTIFICATIONS)
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            state != PermissionState.GRANTED &&
            state != PermissionState.DENIED
        ) {
            requestPermissionForAlias(NOTIFICATIONS, invoke, "notificationsAnswered")
        } else {
            answer(invoke)
        }
    }

    @PermissionCallback
    fun notificationsAnswered(invoke: Invoke) = answer(invoke)

    private fun answer(invoke: Invoke) =
        invoke.resolve(JSObject().put("allowed", NativeBridge.permitted()))

    @Command
    fun openVpnSettings(invoke: Invoke) {
        try {
            ProcessStart.context.startActivity(
                Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            invoke.resolve()
        } catch (_: ActivityNotFoundException) {
            invoke.reject("This device has no VPN settings.")
        }
    }

    @Command
    fun discardPhotos(invoke: Invoke) {
        val context = ProcessStart.context
        val pictures = context.getExternalFilesDir(Environment.DIRECTORY_PICTURES)
        if (deletePhotos(pictures, context.cacheDir)) {
            invoke.resolve()
        } else {
            invoke.reject("A photo could not be deleted.")
        }
    }

    @Command
    fun alwaysOn(invoke: Invoke) {
        val answer = JSObject()
        MasterVpnService.alwaysOn()?.let {
            answer.put(
                "alwaysOn",
                JSObject().put("enabled", it.enabled).put("lockdown", it.lockdown),
            )
        }
        invoke.resolve(answer)
    }
}
