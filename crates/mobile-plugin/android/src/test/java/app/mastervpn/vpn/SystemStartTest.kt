package app.mastervpn.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemStartTest {
    @Test
    fun `only the app's own action is the app's start`() {
        assertEquals(StartedBy.APP, StartedBy.of("app.mastervpn.vpn.RUN"))
        // `VpnConfig.SERVICE_INTERFACE`, which Android starts the service with.
        assertEquals(StartedBy.SYSTEM, StartedBy.of("android.net.VpnService"))
        assertEquals(StartedBy.SYSTEM, StartedBy.of(null))
    }

    @Test
    fun `a start is held until it is let go, and only the last one`() {
        val start = SystemStart()
        assertFalse(start.isHeld)
        assertFalse(start.letGo())
        val first = start.begin()
        assertTrue(start.isHeld(first))
        assertTrue(start.letGo())
        assertFalse(start.isHeld(first))
        val second = start.begin()
        assertNotEquals(first, second)
        assertFalse(start.isHeld(first))
        assertTrue(start.isHeld(second))
    }

    @Test
    fun `a notice that Rust does not have claims no connection`() {
        assertEquals(
            listOf(Notice.CONNECTING, Notice.CONNECTED, Notice.NOT_CONNECTED, Notice.NOT_CONNECTED),
            (0..3).map(Notice::of),
        )
    }

    @Test
    fun `a start that the user has to help leaves its notice`() {
        assertEquals(
            Afterwards.LEAVE_NOTICE,
            Afterwards.of(held = true, hasSession = false, needsUser = true),
        )
        assertEquals(
            Afterwards.LEAVE,
            Afterwards.of(held = true, hasSession = false, needsUser = false),
        )
        for (needsUser in listOf(false, true)) {
            assertEquals(
                Afterwards.NOTHING,
                Afterwards.of(held = true, hasSession = true, needsUser),
            )
            assertEquals(
                Afterwards.NOTHING,
                Afterwards.of(held = false, hasSession = false, needsUser),
            )
        }
    }
}
