package app.mastervpn.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val BROWSER = "org.example.browser"
private const val OWN = "org.example.vpn"
private const val MAPS = "org.example.maps"

class AppsTest {
    /** The builder's two lists. */
    private class Lists(private val installed: Set<String>) {
        val allowed = mutableListOf<String>()
        val disallowed = mutableListOf<String>()

        fun set(mode: AppMode, apps: List<String> = listOf(BROWSER, MAPS)): Int =
            setApart(
                AppRules(mode, apps),
                OWN,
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
        val direct = Lists(setOf(MAPS))
        assertEquals(1, direct.set(AppMode.DIRECT))
        assertEquals(listOf(MAPS), direct.disallowed)
        val alone = Lists(setOf(MAPS))
        assertEquals(1, alone.set(AppMode.TUNNEL_ONLY))
        assertEquals(listOf(MAPS), alone.allowed)
    }

    /** It is installed, and yet none of the apps that the user could mean. */
    @Test
    fun thisAppIsOnNeitherList() {
        val installed = setOf(OWN, MAPS)
        for (mode in AppMode.entries) {
            val lists = Lists(installed)
            assertEquals(1, lists.set(mode, listOf(OWN, MAPS)))
            assertEquals(listOf(MAPS), lists.allowed + lists.disallowed)
        }
        assertThrows(AppsMissing::class.java) {
            Lists(installed).set(AppMode.TUNNEL_ONLY, listOf(OWN, BROWSER))
        }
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
