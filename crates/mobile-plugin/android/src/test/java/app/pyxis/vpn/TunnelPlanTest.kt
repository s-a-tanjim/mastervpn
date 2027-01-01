package app.pyxis.vpn

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private val FULL_IPV4 = prefixes("0.0.0.0/0")
private val FULL_IPV6 = prefixes("::/0")
/** What the controller blocks beside an IPv4 full tunnel. */
private val BLOCKED_IPV6 = prefixes("2000::/3", "fc00::/7")

private fun prefixes(vararg texts: String) = texts.map(Prefix::parse)

private fun settings(
    addresses: List<Prefix> = prefixes("198.51.100.7/32"),
    routes: List<Prefix> = emptyList(),
    blocked: List<Prefix> = emptyList(),
    dnsServers: List<String> = emptyList(),
    mtu: Int = 1420,
) = TunnelSettings(addresses, routes, blocked, dnsServers, emptyList(), mtu)

class TunnelPlanTest {
    @Test
    fun aFullTunnelOfBothFamiliesLeavesNoneOutside() {
        val plan =
            planTunnel(
                settings(
                    addresses = prefixes("198.51.100.7/32", "2001:db8::7/128"),
                    routes = FULL_IPV4 + FULL_IPV6,
                ),
            )
        assertEquals(FULL_IPV4 + FULL_IPV6, plan.routes)
        assertTrue(plan.untouched.isEmpty())
    }

    @Test
    fun anIpv4SplitTunnelLeavesIpv6Untouched() {
        val plan = planTunnel(settings(routes = prefixes("203.0.113.0/24")))
        assertEquals(prefixes("203.0.113.0/24"), plan.routes)
        assertEquals(setOf(Family.IPV6), plan.untouched)
    }

    @Test
    fun aFamilyThatIsOnlyBlockedIsLeftToAndroidToRefuse() {
        val plan = planTunnel(settings(routes = FULL_IPV4, blocked = BLOCKED_IPV6, mtu = 1200))
        assertEquals(FULL_IPV4, plan.routes)
        assertTrue(plan.untouched.isEmpty())
    }

    @Test
    fun blockedNetworksOfACarriedFamilyEnterTheVpn() {
        val plan =
            planTunnel(
                settings(
                    routes = FULL_IPV4 + prefixes("2001:db8:8::/48"),
                    blocked = BLOCKED_IPV6 + prefixes("192.0.2.0/24"),
                ),
            )
        assertEquals(
            FULL_IPV4 + prefixes("2001:db8:8::/48") + BLOCKED_IPV6 + prefixes("192.0.2.0/24"),
            plan.routes,
        )
        assertTrue(plan.untouched.isEmpty())
    }

    @Test
    fun aFamilyWithOnlyADnsServerIsNotUntouched() {
        val plan =
            planTunnel(
                settings(
                    routes = prefixes("203.0.113.0/24"),
                    blocked = BLOCKED_IPV6,
                    dnsServers = listOf("2001:db8:8::53"),
                ),
            )
        assertEquals(listOf("2001:db8:8::53"), plan.dnsServers)
        assertEquals(prefixes("203.0.113.0/24") + BLOCKED_IPV6, plan.routes)
        assertTrue(plan.untouched.isEmpty())
    }

    @Test
    fun withoutRoutesTheFamilyOfTheAddressIsStillTheVpns() {
        val plan = planTunnel(settings())
        assertTrue(plan.routes.isEmpty())
        assertEquals(setOf(Family.IPV6), plan.untouched)
    }

    @Test
    fun ipv6IsRefusedOnAnInterfaceThatCannotCarryIt() {
        for (carrying in
            listOf(
                settings(routes = FULL_IPV6, mtu = 1279),
                settings(addresses = prefixes("2001:db8::7/128"), mtu = 1279),
                settings(dnsServers = listOf("2001:db8:8::53"), mtu = 1279),
            )) {
            assertThrows(IllegalArgumentException::class.java) { planTunnel(carrying) }
        }
        planTunnel(settings(routes = FULL_IPV6, mtu = 1280))
    }

    /** A Rust test reads the same files. */
    @Test
    fun readsAndWritesWhatRustDoes() {
        val fixtures = File("../../../tests/fixtures/mobile")
        assertEquals(
            TunnelSettings(
                addresses = prefixes("198.51.100.7/32", "2001:db8:7::7/128"),
                routes = prefixes("203.0.113.0/24", "2001:db8:8::/48"),
                blocked = prefixes("192.0.2.0/24"),
                dnsServers = listOf("203.0.113.53", "2001:db8:8::53"),
                searchDomains = listOf("corp.example.com"),
                mtu = 1420,
            ),
            TunnelSettings.parse(File(fixtures, "tunnel-settings.json").readText()),
        )
        val underlying =
            Underlying(
                listOf("192.0.2.23/24", "2001:db8:1::23/64"),
                online = true,
                dnsServers = listOf("192.0.2.53", "fe80::53"),
                searchDomains = listOf("home.example"),
                interfaceName = "wlan0",
                handle = 7,
                privateDns = true,
                localNetworkDenied = true,
            )
        val written = JSONObject(underlying.toJson())
        val expected = JSONObject(File(fixtures, "underlying-android.json").readText())
        assertEquals(expected.keys().asSequence().toSet(), written.keys().asSequence().toSet())
        for (name in expected.keys()) {
            assertEquals(expected[name].toString(), written[name].toString())
        }
    }
}
