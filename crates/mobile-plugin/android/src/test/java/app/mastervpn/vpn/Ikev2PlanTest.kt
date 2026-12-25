package app.mastervpn.vpn

import java.io.File
import java.net.InetAddress
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The files are Rust's too (`crates/service/src/mobile/tests.rs`). */
class Ikev2PlanTest {
    private fun fixture(name: String) = File("../../../tests/fixtures/mobile", name).readText()

    private fun selector(first: String, last: String) =
        Ikev2Selector(InetAddress.getByName(first), InetAddress.getByName(last))

    @Test
    fun aPasswordProfileIsReadWhole() {
        val plan = Ikev2Plan.parse(fixture("ikev2-settings-password.json"))
        assertEquals("192.0.2.1", plan.serverAddress)
        assertEquals(
            Ikev2Identity(Ikev2Identity.Kind.NAME, "vpn.example.com"),
            plan.remoteId,
        )
        assertEquals(Ikev2Identity(Ikev2Identity.Kind.KEY_ID, "zoë"), plan.localId)
        assertEquals("zoë", plan.username)
        assertNotNull(plan.authority)
        assertEquals(
            listOf(
                Ikev2Proposal(listOf(20 to 256, 28 to 0), emptyList(), listOf(5), listOf(31, 14)),
                Ikev2Proposal(listOf(12 to 256), listOf(12), listOf(5), listOf(14)),
            ),
            plan.ikeProposals,
        )
        assertEquals(
            listOf(Ikev2Proposal(listOf(20 to 256), emptyList(), emptyList(), emptyList())),
            plan.espProposals,
        )
        assertEquals(
            listOf(
                selector("0.0.0.0", "255.255.255.255"),
                selector("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ),
            plan.selectors,
        )
        assertEquals(setOf(Family.IPV4, Family.IPV6), plan.families)
        assertEquals(1360, plan.maxMtu)
    }

    @Test
    fun aKeyProfileHasNoUserAndAsksForItsFamilyOnly() {
        val plan = Ikev2Plan.parse(fixture("ikev2-settings-key.json"))
        assertNull(plan.username)
        assertNull(plan.authority)
        assertEquals(Ikev2Identity(Ikev2Identity.Kind.ADDRESS, "2001:db8::1"), plan.remoteId)
        assertEquals(
            Ikev2Identity(Ikev2Identity.Kind.EMAIL, "phone@example.com"),
            plan.localId,
        )
        assertEquals(
            listOf(Ikev2Proposal(listOf(13 to 128), listOf(5), listOf(8), listOf(16))),
            plan.ikeProposals,
        )
        assertEquals(
            listOf(Ikev2Proposal(listOf(12 to 128), listOf(2), emptyList(), listOf(15))),
            plan.espProposals,
        )
        assertEquals(setOf(Family.IPV4), plan.families)
    }

    @Test
    fun anUnknownNameIsAnError() {
        val text = fixture("ikev2-settings-password.json")
        for ((known, unknown) in
            listOf(
                "aesGcm16" to "null",
                "curve25519" to "ecp256",
                "eapMschapv2" to "eapOnly",
                "\"name\"" to "\"any\"",
            )) {
            val changed = text.replace(known, unknown)
            assertFalse(changed == text)
            assertThrows(Exception::class.java) { Ikev2Plan.parse(changed) }
        }
    }

    @Test
    fun androidsEventsBecomeRusts() {
        fun of(vararg categories: String, type: Int = 1, code: Int? = 24) =
            VpnEvent.of(categories.toSet(), type, code)
        assertEquals(VpnEvent(VpnEvent.Kind.IKE, 24), of(VpnEvent.IKE_ERROR))
        assertEquals(
            VpnEvent(VpnEvent.Kind.NETWORK, 2, recoverable = true),
            of(VpnEvent.NETWORK_ERROR, type = 2, code = 2),
        )
        assertEquals(
            VpnEvent(VpnEvent.Kind.DEACTIVATED),
            of(VpnEvent.DEACTIVATED_BY_USER, type = 0, code = null),
        )
        assertNull(of("android.net.category.EVENT_ALWAYS_ON_STATE_CHANGED"))
        assertNull(of(VpnEvent.IKE_ERROR, code = null))
        assertNull(of())
        val expected = JSONObject(fixture("ikev2-failed.json")).getJSONObject("event")
        assertEquals(plain(expected), plain(of(VpnEvent.IKE_ERROR)?.toJson()))
    }
}
