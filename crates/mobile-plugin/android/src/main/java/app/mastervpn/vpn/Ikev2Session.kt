package app.mastervpn.vpn

import org.json.JSONArray
import org.json.JSONObject

/** One route of a VPN's network, whose packets are [carried] or refused. */
internal data class VpnRoute(val network: String, val carried: Boolean)

/** `VpnNetwork` of `crates/service/src/mobile/system_ikev2.rs`. */
internal data class VpnNetwork(
    val addresses: List<String>,
    val routes: List<VpnRoute>,
    val dnsServers: List<String>,
) {
    fun toJson(): JSONObject {
        val all = routes.map { JSONObject().put("network", it.network).put("carried", it.carried) }
        return JSONObject()
            .put("addresses", JSONArray(addresses))
            .put("routes", JSONArray(all))
            .put("dnsServers", JSONArray(dnsServers))
    }
}

/** What Android says of the app's provisioned profile. */
internal data class ClientState(
    /** `VpnProfileState.STATE_*`. */
    val state: Int,
    val sessionKey: String?,
    val alwaysOn: Boolean,
)

/** Android's own IKEv2 client, which has one profile of each app. */
internal interface SystemClient {
    /** Stores the profile. `false` without the user's consent to a VPN. */
    fun provision(plan: Ikev2Plan, secret: ByteArray): Boolean

    /** The key of the session that this starts. */
    fun start(): String

    /** `null` when none of the app's profiles runs. */
    fun state(): ClientState?

    fun stop()

    fun delete()

    fun network(): VpnNetwork?
}

/** Where the ids of the session outlive the process. They are no secret. */
internal interface SessionRecord {
    var session: String?
}

/**
 * The one IKEv2 session. Android has the profile, with its password or key, for
 * as long as there is a session on record and no longer.
 */
internal class Ikev2Session(
    private val client: SystemClient,
    private val record: SessionRecord,
    /** Between two looks at a session that is to end. */
    private val pause: () -> Unit = { Thread.sleep(PAUSE_MILLIS) },
) {
    /** Android's name for the session. Rust asks, and Android tells, on other threads. */
    @Volatile private var key: String? = null

    @Volatile private var heard: Pair<String, VpnEvent>? = null

    /** The session on record, `SystemSession` in Rust. */
    val onRecord: String?
        get() = record.session

    /**
     * [session] goes on record before Android has anything: a process that ends
     * in between leaves nothing unknown.
     */
    fun start(session: String, plan: Ikev2Plan, secret: ByteArray): Int {
        key = null
        heard = null
        record.session = session
        if (!client.provision(plan, secret)) return end(NOT_PERMITTED)
        key = client.start()
        // Only a session that runs tells of it.
        if (client.state()?.alwaysOn == true) return end(ALWAYS_ON)
        return STARTED
    }

    private fun end(answer: Int): Int {
        stop()
        return answer
    }

    /**
     * Stops, then deletes. Android turns its always-on VPN off together with
     * "Block connections without VPN" when the profile that runs is deleted, so
     * one that does not stop stays, and this fails.
     */
    fun stop() {
        client.stop()
        var left = LOOKS
        while (runs() && left-- > 0) pause()
        check(!runs()) { "Android still runs the IKEv2 session" }
        client.delete()
        record.session = null
        key = null
        heard = null
    }

    private fun runs(): Boolean {
        val state = client.state()?.state ?: DISCONNECTED
        return state == CONNECTING || state == CONNECTED || client.network() != null
    }

    /** An event of another session, such as the one before, says nothing of this one. */
    fun hear(sessionKey: String?, event: VpnEvent?) {
        if (sessionKey == null || event == null) return
        // The key may still be on its way to `start`.
        if (key == null || key == sessionKey) heard = sessionKey to event
    }

    /** `SystemVpn` in Rust. */
    fun state(): String {
        // One with another key is not ours, which is over then.
        val state = client.state()?.takeIf { key == null || it.sessionKey == key }
        val event = heard?.takeIf { it.first == key }?.second
        return JSONObject()
            .put("state", nameOf(state?.state ?: DISCONNECTED))
            .put("alwaysOn", state?.alwaysOn == true)
            .put("event", event?.toJson() ?: JSONObject.NULL)
            .put("network", client.network()?.toJson() ?: JSONObject.NULL)
            .toString()
    }

    companion object {
        // The numbers of `startIkev2` in Rust.
        const val STARTED = 0
        const val NOT_PERMITTED = 1
        const val ALWAYS_ON = 2
        const val FAILED = 3

        // Of `VpnProfileState`.
        const val DISCONNECTED = 0
        const val CONNECTING = 1
        const val CONNECTED = 2

        private const val PAUSE_MILLIS = 50L
        private const val LOOKS = 60

        /** A state that is not known is the one that claims least. */
        private fun nameOf(state: Int): String =
            when (state) {
                DISCONNECTED -> "disconnected"
                CONNECTING -> "connecting"
                CONNECTED -> "connected"
                else -> "failed"
            }
    }
}
