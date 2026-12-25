package app.mastervpn.vpn

import android.webkit.WebViewClient
import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RendererWatchClientTest {
    private fun callbacks(type: Class<*>): Set<String> =
        type.declaredMethods
            .filter { Modifier.isPublic(it.modifiers) && !it.isSynthetic }
            .map { "${it.name}(${it.parameterTypes.joinToString { type -> type.name }})" }
            .toSet()

    @Test
    fun everyCallbackOfAndroidsIsPassedOn() {
        val androids = callbacks(WebViewClient::class.java)
        assertTrue(androids.any { it.startsWith("shouldInterceptRequest(") })
        assertEquals(emptySet<String>(), androids - callbacks(RendererWatchClient::class.java))
    }
}
