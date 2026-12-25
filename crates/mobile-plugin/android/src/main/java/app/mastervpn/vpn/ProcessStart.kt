package app.mastervpn.vpn

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Application
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android creates a provider before anything else of a process, so the service
 * has a context and knows the networks without a window. It provides nothing.
 */
class ProcessStart : ContentProvider() {
    override fun onCreate(): Boolean {
        val application = context?.applicationContext as? Application ?: return false
        ProcessStart.application = application
        application.registerActivityLifecycleCallbacks(ActivityWatch)
        Networks.watch(application)
        return true
    }

    override fun query(
        uri: Uri,
        projection: Array<String>?,
        selection: String?,
        selectionArgs: Array<String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<String>?,
    ): Int = 0

    companion object {
        // The application lives as long as the process: nothing leaks.
        @SuppressLint("StaticFieldLeak")
        private lateinit var application: Application

        val context: Context
            get() = application

        fun hasActivity(): Boolean = ActivityWatch.count.get() > 0
    }
}

/**
 * Tells Rust of a new activity, which needs a window when the last one is gone,
 * and when none is visible. Each activity can show a profile and lose its
 * renderer.
 */
private object ActivityWatch : Application.ActivityLifecycleCallbacks {
    val count = AtomicInteger()

    /** A new activity can start before the last one has stopped. Main thread only. */
    private var visible = 0

    /** Before the activity's own `onCreate`, so before anything is drawn. */
    override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) =
        activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
        count.incrementAndGet()
    }

    override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) =
        LostRenderer.watch(activity)

    override fun onActivityStarted(activity: Activity) {
        visible++
        LostRenderer.shown(activity)
        NativeBridge.tellActivityStarted()
    }

    override fun onActivityDestroyed(activity: Activity) {
        count.decrementAndGet()
    }

    override fun onActivityResumed(activity: Activity) {}

    override fun onActivityPaused(activity: Activity) {}

    override fun onActivityStopped(activity: Activity) {
        visible--
        if (visible == 0) NativeBridge.tellActivitiesHidden()
    }

    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
}
