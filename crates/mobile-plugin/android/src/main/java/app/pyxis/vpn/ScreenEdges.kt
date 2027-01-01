package app.pyxis.vpn

import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.webkit.WebView
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsCompat.Type
import kotlin.math.ceil

/**
 * What the system's bars and a cutout cover of the window, in CSS pixels. The
 * page is drawn under them, and a WebView's own `safe-area-inset-*` can have
 * the cutout alone, so that Android's buttons lie on the app's.
 */
internal data class ScreenEdges(val top: Int, val right: Int, val bottom: Int, val left: Int) {
    /** Sets the variables of `index.css`. */
    fun script(): String =
        listOf("top" to top, "right" to right, "bottom" to bottom, "left" to left)
            .joinToString("") { (edge, size) ->
                "document.documentElement.style.setProperty('--inset-$edge','${size}px');"
            }

    companion object {
        /**
         * Tells the page now and after each change, such as a turned device.
         * The keyboard makes [content] shorter instead, and the page with it:
         * a window drawn to the edges of the screen is not resized for it.
         */
        @Suppress("DEPRECATION") // Android 10 knows nothing newer.
        fun follow(window: Window, content: ViewGroup, webView: WebView) {
            // Android tells only such a window of its keyboard.
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            ViewCompat.setOnApplyWindowInsetsListener(content) { _, insets ->
                content.setPadding(0, 0, 0, insets.getInsets(Type.ime()).bottom)
                tell(webView, insets)
                WindowInsetsCompat.Builder(insets).setInsets(Type.ime(), Insets.NONE).build()
            }
        }

        /** A page that was just loaded knows nothing of them yet. */
        fun tell(webView: WebView) {
            ViewCompat.getRootWindowInsets(webView)?.let { tell(webView, it) }
        }

        private fun tell(webView: WebView, insets: WindowInsetsCompat) {
            val covered = insets.getInsets(Type.systemBars() or Type.displayCutout())
            val keyboard = insets.getInsets(Type.ime()).bottom > 0
            val density = webView.resources.displayMetrics.density
            val edges =
                ScreenEdges(
                    top = cssPixels(covered.top, density),
                    right = cssPixels(covered.right, density),
                    // The keyboard lies on the navigation bar.
                    bottom = if (keyboard) 0 else cssPixels(covered.bottom, density),
                    left = cssPixels(covered.left, density),
                )
            webView.evaluateJavascript(edges.script(), null)
        }
    }
}

/** Rounded up, so that nothing is covered by a part of a pixel. */
internal fun cssPixels(pixels: Int, density: Float): Int = ceil(pixels / density).toInt()
