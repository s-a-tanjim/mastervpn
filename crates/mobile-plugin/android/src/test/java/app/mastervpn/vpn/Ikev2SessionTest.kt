package app.mastervpn.vpn

import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val SESSION = """{"id":"one"}"""
private const val KEY = "android's key"
private val FIXTURES = File("../../../tests/fixtures/mobile")

private class FakeClient(val record: FakeRecord) : SystemClient {
    val calls = mutableListOf<String>()
    var consented = true
    var alwaysOn = false
    var stops = true
    var startFails = false
    var state: Int? = null
    var network: VpnNetwork? = null
    var unknownNetwork = false

    override fun provision(plan: Ikev2Plan, secret: ByteArray): Boolean {
        // Known before Android has it.
        assertEquals(SESSION, record.session)
        calls += "provision"
        return consented
    }

    override fun start(): String {
        calls += "start"
        if (startFails) throw IllegalStateException("a word of the profile")
        state = 1
        return KEY
    }

    override fun hasNetwork() = network != null || unknownNetwork

    override fun state() = state?.let { ClientState(it, KEY, alwaysOn) }

    override fun stop() {
        calls += "stop"
        if (stops) {
            state = null
            network = null
            unknownNetwork = false
        }
    }

    override fun delete() {
        calls += "delete"
    }

    override fun network() = if (unknownNetwork) error("a route of type 9") else network
}

private class FakeRecord : SessionRecord {
    override var session: String? = null
    override var alwaysOn = false
}

class Ikev2SessionTest {
    private val record = FakeRecord()
    private val client = FakeClient(record)
    private val session = Ikev2Session(client, record, pause = {})
    private val plan =
        Ikev2Plan.parse(File(FIXTURES, "ikev2-settings-password.json").readText())

    private var hasAddedAuthorities = false

    private fun start(plan: Ikev2Plan = this.plan) =
        session.start(SESSION, plan, "secret".toByteArray()) { hasAddedAuthorities }

    private fun assertNothingLeft() {
        assertEquals(listOf("stop", "delete"), client.calls.takeLast(2))
        assertNull(record.session)
    }

    @Test
    fun aSessionIsStoppedBeforeItsProfileIsDeleted() {
        assertEquals(Ikev2Session.STARTED, start())
        assertEquals(SESSION, session.onRecord)
        session.stop()
        assertEquals(listOf("provision", "start", "stop", "delete"), client.calls)
        assertNull(session.onRecord)
    }

    @Test
    fun aProfileThatAndroidGoesOnRunningIsNotDeleted() {
        start()
        client.stops = false
        assertThrows(IllegalStateException::class.java) { session.stop() }
        assertFalse("delete" in client.calls)
        assertEquals(SESSION, session.onRecord)
        // The network can outlive the state.
        client.state = null
        client.network = VpnNetwork(emptyList(), emptyList(), emptyList())
        assertThrows(IllegalStateException::class.java) { session.stop() }
        client.network = null
        client.unknownNetwork = true
        assertThrows(IllegalStateException::class.java) { session.state() }
        assertThrows(IllegalStateException::class.java) { session.stop() }
        // One that failed is still the one Android has.
        client.unknownNetwork = false
        client.state = 3
        assertThrows(IllegalStateException::class.java) { session.stop() }
        assertFalse("delete" in client.calls)
        client.stops = true
        session.stop()
        assertNothingLeft()
    }

    @Test
    fun aProfileWithoutConsentOrBesideAnAlwaysOnVpnIsTakenBack() {
        client.consented = false
        assertEquals(Ikev2Session.NOT_PERMITTED, start())
        assertFalse("start" in client.calls)
        assertNothingLeft()
        client.consented = true
        client.alwaysOn = true
        assertEquals(Ikev2Session.ALWAYS_ON, start())
        assertNothingLeft()
    }

    @Test
    fun anAlwaysOnVpnThatWasSeenRefusesBeforeAndroidIsToldAnything() {
        client.alwaysOn = true
        assertEquals(Ikev2Session.ALWAYS_ON, start())
        assertTrue(record.alwaysOn)
        client.calls.clear()
        assertEquals(Ikev2Session.ALWAYS_ON, start())
        assertTrue(client.calls.isEmpty())
        assertNull(record.session)
        // Only another start can tell whether the user has turned it off.
        client.alwaysOn = false
        assertEquals(Ikev2Session.STARTED, start())
        client.alwaysOn = true
        session.state()
        assertTrue(record.alwaysOn)
    }

    @Test
    fun withoutAnAuthorityInTheProfileOnlyAndroidsOwnMayVouch() {
        hasAddedAuthorities = true
        val open = plan.copy(authority = null)
        assertEquals(Ikev2Session.ADDED_AUTHORITIES, start(open))
        assertTrue(client.calls.isEmpty())
        assertNull(record.session)
        val withKey = File(FIXTURES, "ikev2-settings-key.json").readText()
        assertEquals(Ikev2Session.STARTED, start(Ikev2Plan.parse(withKey)))
        assertEquals(Ikev2Session.STARTED, start(plan.copy(authority = authority())))
        hasAddedAuthorities = false
        assertEquals(Ikev2Session.STARTED, start(open))
    }

    private fun authority() =
        File("../../../tests/fixtures/sstp/ca.crt").inputStream().use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }

    @Test
    fun withoutAControllerOnlyASessionThatIsOverIsStopped() {
        start()
        client.state = 2
        session.stopIfOver()
        assertFalse("stop" in client.calls)
        client.state = 3
        client.network = VpnNetwork(emptyList(), emptyList(), emptyList())
        session.stopIfOver()
        assertFalse("stop" in client.calls)
        client.network = null
        session.stopIfOver()
        assertNothingLeft()
        client.calls.clear()
        session.stopIfOver()
        assertTrue(client.calls.isEmpty())
    }

    @Test
    fun aStartThatFailsStaysOnRecordUntilItIsStopped() {
        client.startFails = true
        assertThrows(IllegalStateException::class.java) { start() }
        assertEquals(SESSION, session.onRecord)
        session.stop()
        assertNothingLeft()
    }

    @Test
    fun onlyEventsOfThisSessionCount() {
        fun event() = JSONObject(session.state()).opt("event")
        val refused = VpnEvent(VpnEvent.Kind.IKE, 24)
        start()
        session.hear("another", refused)
        session.hear(null, refused)
        assertEquals(JSONObject.NULL, event())
        session.hear(KEY, null)
        assertEquals(JSONObject.NULL, event())
        session.hear(KEY, refused)
        assertEquals(24, (event() as JSONObject).getInt("code"))
        session.stop()
        // Android also tells of our own stop.
        session.hear(KEY, VpnEvent(VpnEvent.Kind.DEACTIVATED))
        assertEquals(JSONObject.NULL, event())
    }

    /** Rust reads the same files (`crates/service/src/mobile/tests.rs`). */
    @Test
    fun theStateIsTheJsonThatRustReads() {
        fun assertSame(name: String) {
            val expected = JSONObject(File(FIXTURES, name).readText())
            assertEquals(name, plain(expected), plain(JSONObject(session.state())))
        }
        start()
        client.state = 2
        client.network =
            VpnNetwork(
                listOf("198.51.100.7/32"),
                listOf(VpnRoute("0.0.0.0/0", true), VpnRoute("::/0", false)),
                listOf("10.8.0.1"),
            )
        session.hear(KEY, VpnEvent(VpnEvent.Kind.NETWORK, 2, recoverable = true))
        assertSame("ikev2-connected.json")
        client.state = 3
        client.network = null
        session.hear(KEY, VpnEvent(VpnEvent.Kind.IKE, 24))
        assertSame("ikev2-failed.json")
        client.state = null
        assertEquals("disconnected", JSONObject(session.state()).getString("state"))
    }
}
