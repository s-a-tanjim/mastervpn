package app.mastervpn.vpn

import android.net.RouteInfo
import app.mastervpn.vpn.KnownNetwork.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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
        fun of(network: KnownNetwork?) = Underlying.of(network, privateDns = false)
        assertEquals(of(wifi), of(wifi.copy(validated = false)))
        assertNotEquals(of(wifi), of(null))
        for (other in
            listOf(
                wifi.copy(id = 2),
                wifi.copy(addresses = listOf("192.0.2.9/24")),
                wifi.copy(dnsServers = listOf("192.0.2.53")),
                wifi.copy(searchDomains = listOf("home.example")),
                wifi.copy(interfaceName = "wlan0"),
            )) {
            assertNotEquals(of(wifi), of(other))
        }
        val told = of(wifi.copy(dnsServers = listOf("192.0.2.53")))
        assertEquals(listOf("192.0.2.53"), told.dnsServers)
        assertEquals(1L, told.handle)
        assertTrue(told.online)
        assertFalse("interface" in of(wifi).toJson())
    }

    /** It is the phone's setting, which no change of the network turns off. */
    @Test
    fun aProviderForPrivateDnsIsReportedOnEveryNetworkAndOnNone() {
        assertTrue(namesProvider(listOf(null, "dns.example"), last = false))
        assertFalse(namesProvider(listOf(null), last = true))
        assertTrue(namesProvider(emptyList(), last = true))
        assertFalse(namesProvider(emptyList(), last = false))
        val offline = Underlying.of(null, privateDns = true)
        assertTrue(offline.privateDns)
        assertFalse(offline.online)
        assertNotEquals(offline, Underlying.of(null, privateDns = false))
    }

    @Test
    fun onlyKnownKindsOfRoutesPass() {
        assertTrue(isCarried(RouteInfo.RTN_UNICAST))
        assertFalse(isCarried(RouteInfo.RTN_UNREACHABLE))
        for (type in listOf(0, RouteInfo.RTN_THROW)) {
            assertThrows(IllegalStateException::class.java) { isCarried(type) }
        }
    }

    @Test
    fun searchDomainsAreTakenApart() {
        val both = listOf("home.example", "lan.example")
        assertEquals(both, searchDomains("home.example lan.example"))
        assertEquals(both, searchDomains("home.example, lan.example"))
        assertEquals(emptyList<String>(), searchDomains(null))
    }
}
