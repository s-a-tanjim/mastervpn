package app.mastervpn.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val BROWSER = "org.example.browser"
private const val MAPS = "org.example.maps"

class AppsTest {
    /** The builder's two lists. */
    private class Lists(private val installed: Set<String>) {
        val allowed = mutableListOf<String>()
        val disallowed = mutableListOf<String>()

        fun set(mode: AppMode) =
            setApart(
                AppRules(mode, listOf(BROWSER, MAPS)),
                allow = { add(allowed, it) },
                disallow = { add(disallowed, it) },
            )

        private fun add(list: MutableList<String>, app: String): Boolean =
            (app in installed).also { if (it) list.add(app) }
    }

    @Test
    fun eachModeFillsOnlyItsOwnList() {
        val direct = Lists(setOf(BROWSER, MAPS)).apply { set(AppMode.DIRECT) }
        assertEquals(listOf(BROWSER, MAPS), direct.disallowed)
        assertTrue(direct.allowed.isEmpty())
        val alone = Lists(setOf(BROWSER, MAPS)).apply { set(AppMode.TUNNEL_ONLY) }
        assertEquals(listOf(BROWSER, MAPS), alone.allowed)
        assertTrue(alone.disallowed.isEmpty())
    }

    @Test
    fun anAppThatIsNotInstalledIsLeftOut() {
        val direct = Lists(setOf(MAPS)).apply { set(AppMode.DIRECT) }
        assertEquals(listOf(MAPS), direct.disallowed)
        val alone = Lists(setOf(MAPS)).apply { set(AppMode.TUNNEL_ONLY) }
        assertEquals(listOf(MAPS), alone.allowed)
    }

    @Test
    fun withNoAppLeftOnlyDirectAppsConnect() {
        assertTrue(Lists(emptySet()).apply { set(AppMode.DIRECT) }.disallowed.isEmpty())
        assertThrows(AppsMissing::class.java) { Lists(emptySet()).set(AppMode.TUNNEL_ONLY) }
    }

    /** A Rust test reads the same file. */
    @Test
    fun readsTheAppsThatRustWrites() {
        val json = File("../../../tests/fixtures/mobile/tunnel-settings-apps.json").readText()
        val plan = planTunnel(TunnelSettings.parse(json))
        assertEquals(AppRules(AppMode.TUNNEL_ONLY, listOf(BROWSER, MAPS)), plan.apps)
        // What the tunnel does not carry still enters it, or is refused.
        assertEquals(listOf("203.0.113.0/24", "0.0.0.0/0").map(Prefix::parse), plan.routes)
        assertTrue(plan.untouched.isEmpty())
    }
}
