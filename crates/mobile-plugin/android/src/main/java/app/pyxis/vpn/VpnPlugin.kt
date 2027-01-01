package app.pyxis.vpn

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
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
private const val LOCAL_NETWORK = "localNetwork"

/** Each permission that the user is asked for, with the first Android that has it. */
private val ASKED_SINCE = mapOf(NOTIFICATIONS to 33, LOCAL_NETWORK to LOCAL_NETWORK_SINCE)

/** What needs a window. Only Rust calls it (`crates/mobile-plugin/src/lib.rs`). */
@TauriPlugin(
    permissions = [
        Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = NOTIFICATIONS),
        Permission(strings = [Manifest.permission.ACCESS_LOCAL_NETWORK], alias = LOCAL_NETWORK),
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
            askForPermissions(invoke)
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
        if (NativeBridge.permitted()) askForPermissions(invoke) else answer(invoke)
    }

    /**
     * The VPN works without them: Android then hides its notification, and a
     * server in the device's own network is out of reach.
     */
    private fun askForPermissions(invoke: Invoke) {
        val states = getPermissionStates()
        val open = ASKED_SINCE.filter { (permission, since) ->
            Build.VERSION.SDK_INT >= since &&
                states[permission] != PermissionState.GRANTED &&
                states[permission] != PermissionState.DENIED
        }.keys
        if (open.isEmpty()) {
            answer(invoke)
        } else {
            requestPermissionForAliases(open.toTypedArray(), invoke, "permissionsAnswered")
        }
    }

    @PermissionCallback
    fun permissionsAnswered(invoke: Invoke) = answer(invoke)

    private fun answer(invoke: Invoke) =
        invoke.resolve(JSObject().put("allowed", NativeBridge.permitted()))

    @Command
    fun openVpnSettings(invoke: Invoke) = open(Intent(Settings.ACTION_VPN_SETTINGS), invoke)

    /** The system's page of this app, with its permissions. */
    @Command
    fun openAppSettings(invoke: Invoke) {
        val app = Uri.fromParts("package", ProcessStart.context.packageName, null)
        open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app), invoke)
    }

    private fun open(settings: Intent, invoke: Invoke) {
        try {
            ProcessStart.context.startActivity(settings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            invoke.resolve()
        } catch (_: ActivityNotFoundException) {
            invoke.reject("This device has no such settings.")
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
        PyxisService.alwaysOn()?.let {
            answer.put(
                "alwaysOn",
                JSObject().put("enabled", it.enabled).put("lockdown", it.lockdown),
            )
        }
        invoke.resolve(answer)
    }
}
