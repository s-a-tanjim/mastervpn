package app.mastervpn.vpn

import app.mastervpn.vpn.KnownNetwork.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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

    @Test
    fun whatLookupsNeedIsReportedAndItsChangeIsAMove() {
        val wifi = network(1, Kind.WIFI)
        assertFalse(moved(wifi, wifi.copy(validated = false)))
        assertFalse(moved(null, null))
        assertTrue(moved(wifi, null))
        assertTrue(moved(wifi, wifi.copy(id = 2)))
        for (other in
            listOf(
                wifi.copy(addresses = listOf("192.0.2.9/24")),
                wifi.copy(dnsServers = listOf("192.0.2.53")),
                wifi.copy(searchDomains = listOf("home.example")),
                wifi.copy(interfaceName = "wlan0"),
                wifi.copy(privateDns = true),
            )) {
            assertTrue(moved(wifi, other))
        }
        val told = Underlying.of(wifi.copy(dnsServers = listOf("192.0.2.53"), privateDns = true))
        assertEquals(listOf("192.0.2.53"), told.dnsServers)
        assertTrue(told.online && told.privateDns)
        assertFalse(Underlying.of(null).online)
        assertFalse("interface" in Underlying.of(wifi).toJson())
    }

    @Test
    fun searchDomainsAreTakenApart() {
        val both = listOf("home.example", "lan.example")
        assertEquals(both, searchDomains("home.example lan.example"))
        assertEquals(both, searchDomains("home.example, lan.example"))
        assertEquals(emptyList<String>(), searchDomains(null))
    }
}
