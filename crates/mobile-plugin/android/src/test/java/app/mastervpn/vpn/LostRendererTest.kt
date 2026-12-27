package app.mastervpn.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class LostRendererTest {
    @Test
    fun theFirstLossRebuildsTheWindow() {
        // Right after the device started, too.
        assertEquals(
            LostWindow.REBUILD,
            afterLoss(visible = true, nowMillis = 0, lastRebuildMillis = null),
        )
    }

    @Test
    fun aRebuiltWindowThatIsLostSoonIsNotRebuiltAgain() {
        val rebuilt = 5_000L
        fun after(millis: Long) = afterLoss(visible = true, rebuilt + millis, rebuilt)
        assertEquals(LostWindow.CLOSE, after(0))
        assertEquals(LostWindow.CLOSE, after(REBUILD_PAUSE_MILLIS - 1))
        assertEquals(LostWindow.REBUILD, after(REBUILD_PAUSE_MILLIS))
    }

    @Test
    fun aHiddenWindowWaitsForTheUserAndIsNeverClosed() {
        for (lastRebuild in listOf(null, 5_000L)) {
            assertEquals(
                LostWindow.REBUILD_WHEN_SHOWN,
                afterLoss(visible = false, nowMillis = 5_001, lastRebuildMillis = lastRebuild),
            )
        }
    }
}
