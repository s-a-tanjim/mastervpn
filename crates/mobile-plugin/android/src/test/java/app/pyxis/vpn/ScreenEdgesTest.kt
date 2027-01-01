package app.pyxis.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class ScreenEdgesTest {
    @Test
    fun aPartOfAPixelCountsAsAWholeOne() {
        assertEquals(49, cssPixels(82, 1.7f))
        assertEquals(48, cssPixels(96, 2f))
        assertEquals(0, cssPixels(0, 1.7f))
    }

    @Test
    fun thePageGetsEachEdgeUnderItsOwnName() {
        val set = "document.documentElement.style.setProperty"
        assertEquals(
            "$set('--inset-top','33px');$set('--inset-right','0px');" +
                "$set('--inset-bottom','49px');$set('--inset-left','2px');",
            ScreenEdges(top = 33, right = 0, bottom = 49, left = 2).script(),
        )
    }
}
