package app.mastervpn.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LostRendererTest {
    @Test
    fun theFirstLossRebuildsTheWindow() {
        // Right after the device started, too.
        assertTrue(mayRebuild(nowMillis = 0, lastRebuildMillis = null))
    }

    @Test
    fun aRebuiltWindowThatIsLostSoonIsNotRebuiltAgain() {
        val rebuilt = 5_000L
        assertFalse(mayRebuild(rebuilt, rebuilt))
        assertFalse(mayRebuild(rebuilt + REBUILD_PAUSE_MILLIS - 1, rebuilt))
        assertTrue(mayRebuild(rebuilt + REBUILD_PAUSE_MILLIS, rebuilt))
    }
}
