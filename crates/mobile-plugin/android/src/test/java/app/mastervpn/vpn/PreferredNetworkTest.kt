package app.mastervpn.vpn

import app.mastervpn.vpn.KnownNetwork.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PreferredNetworkTest {
    private fun network(id: Long, kind: Kind, validated: Boolean = true) =
        KnownNetwork(id, validated, kind, listOf("192.0.2.$id/24"))

    @Test
    fun wifiComesBeforeMobileData() {
        val mobile = network(1, Kind.CELLULAR)
        val wifi = network(2, Kind.WIFI)
        assertEquals(wifi, preferred(listOf(mobile, wifi)))
        assertEquals(mobile, preferred(listOf(mobile)))
        assertNull(preferred(emptyList()))
    }

    @Test
    fun aNetworkWithInternetComesBeforeOneWithout() {
        val mobile = network(1, Kind.CELLULAR)
        val captive = network(2, Kind.WIFI, validated = false)
        assertEquals(mobile, preferred(listOf(captive, mobile)))
        assertEquals(captive, preferred(listOf(captive)))
    }
}
