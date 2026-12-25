package app.mastervpn.vpn

import android.app.Activity
import android.os.SystemClock
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle

/** A rebuilt window whose renderer ends within this time is not rebuilt again. */
internal const val REBUILD_PAUSE_MILLIS = 60_000L

/** Whether a window whose renderer ended is rebuilt without the user. */
internal fun mayRebuild(nowMillis: Long, lastRebuildMillis: Long?): Boolean =
    lastRebuildMillis == null || nowMillis - lastRebuildMillis >= REBUILD_PAUSE_MILLIS

/**
 * A WebView draws in a process of its own, its renderer. When that crashes, or
 * Android ends it to free memory, Android also ends an app that does not handle
 * it, and here the VPN with it. This gives up the window instead.
 *
 * All of it runs on the main thread.
 */
internal object LostRenderer {
    /** Outlives the activity: the rebuilt one must know of it. */
    private var lastRebuildMillis: Long? = null

    /**
     * Handles the loss for each WebView that [activity] will show. Tauri's own
     * hook, `Plugin.load`, tells a plugin of the process's first WebView only.
     * wry gives a WebView its client, once, before it adds it to the activity,
     * and it does that after the activity's `onCreate`.
     */
    fun watch(activity: Activity) {
        if (activity !is AppCompatActivity) return
        // Not the window's own `findViewById`: AppCompat makes this view when
        // it is first asked for it.
        val content = activity.findViewById<ViewGroup>(android.R.id.content)
        content.setOnHierarchyChangeListener(
            object : ViewGroup.OnHierarchyChangeListener {
                override fun onChildViewAdded(parent: View, child: View) {
                    if (child is WebView) {
                        child.webViewClient =
                            RendererWatchClient(child.webViewClient) { webView, crashed ->
                                giveUp(activity, webView, crashed)
                            }
                    }
                }

                override fun onChildViewRemoved(parent: View, child: View) {}
            },
        )
    }

    private fun giveUp(activity: AppCompatActivity, webView: WebView, crashed: Boolean) {
        // Android allows nothing else with it. What wry still calls on it until
        // the activity is gone does nothing after `destroy`.
        (webView.parent as? ViewGroup)?.removeView(webView)
        webView.destroy()

        val cause = if (crashed) "crashed" else "was ended by Android"
        // An earlier activity's WebView, not yet collected, shares the renderer.
        if (activity.isFinishing || activity.isDestroyed) {
            Log.w(TAG, "The renderer $cause; its window was closed already")
            return
        }
        val now = SystemClock.elapsedRealtime()
        val visible = activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        if (visible && mayRebuild(now, lastRebuildMillis)) {
            lastRebuildMillis = now
            Log.w(TAG, "The renderer $cause; rebuilding the window")
            // As after a change of configuration: Rust keeps its window, and wry
            // makes a new WebView for it.
            activity.recreate()
        } else {
            Log.w(TAG, "The renderer $cause; closing the window")
            // The next activity opens a new one (`open_window` in `phone.rs`).
            activity.finish()
        }
    }

    private const val TAG = "MasterVPN"
}
