package app.mastervpn.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Ikev2VpnProfile
import android.net.VpnManager
import android.net.eap.EapSessionConfig
import android.net.ipsec.ike.ChildSaProposal
import android.net.ipsec.ike.IkeFqdnIdentification
import android.net.ipsec.ike.IkeIdentification
import android.net.ipsec.ike.IkeIpv4AddrIdentification
import android.net.ipsec.ike.IkeIpv6AddrIdentification
import android.net.ipsec.ike.IkeKeyIdIdentification
import android.net.ipsec.ike.IkeRfc822AddrIdentification
import android.net.ipsec.ike.IkeSaProposal
import android.net.ipsec.ike.IkeSessionParams
import android.net.ipsec.ike.IkeTrafficSelector
import android.net.ipsec.ike.IkeTunnelConnectionParams
import android.net.ipsec.ike.TunnelModeChildSessionParams
import android.os.Build
import android.system.OsConstants
import android.util.Log
import androidx.annotation.RequiresApi
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Made with its first use, which only a new enough Android makes. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
private object Client {
    val session = Ikev2Session(AndroidClient(ProcessStart.context), SystemVpn.record)
}

/**
 * IKEv2 by Android's own client, which MasterVPN uses from Android 14 on: 13
 * leaves the app without any VPN once a session ends beside an always-on VPN.
 */
internal object SystemVpn {
    val record: SessionRecord by lazy { Preferences(ProcessStart.context) }

    // The numbers of `ikev2Support` in Rust.
    private const val SUPPORTED = 0
    private const val OLD_ANDROID = 1
    private const val NOT_ON_DEVICE = 2

    fun support(): Int =
        when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> OLD_ANDROID
            ProcessStart.context.packageManager.hasSystemFeature(
                PackageManager.FEATURE_IPSEC_TUNNELS,
            ) -> SUPPORTED
            else -> NOT_ON_DEVICE
        }

    /** No failure's own words are passed on or logged: they can hold what was given. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun start(record: String, settings: String, secret: ByteArray): Int {
        if (MasterVpnService.isAlwaysOn()) return Ikev2Session.ALWAYS_ON
        return try {
            // Keeps the process, and so the state that is shown, while it runs.
            MasterVpnService.hold(ProcessStart.context)
            Client.session.start(record, Ikev2Plan.parse(settings), secret) {
                hasAddedAuthorities(authorities())
            }
        } catch (_: SecurityException) {
            Ikev2Session.NOT_PERMITTED
        } catch (error: Exception) {
            Log.w("MasterVPN", "IKEv2 did not start: ${error.javaClass.simpleName}")
            Ikev2Session.FAILED
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun state(): String = Client.session.state()

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun stop() = Client.session.stop()

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun leftBehind(): String? = Client.session.onRecord

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun stopIfOver() = Client.session.stopIfOver()

    /** An event that Android sends to [VpnEventService]. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun hear(intent: Intent) {
        val code =
            if (intent.hasExtra(VpnEvent.EXTRA_ERROR_CODE)) {
                intent.getIntExtra(VpnEvent.EXTRA_ERROR_CODE, 0)
            } else {
                null
            }
        val event =
            VpnEvent.of(
                intent.categories.orEmpty(),
                intent.getIntExtra(VpnEvent.EXTRA_ERROR_CLASS, 0),
                code,
            )
        Client.session.hear(intent.getStringExtra(VpnEvent.EXTRA_SESSION_KEY), event)
    }
}

private class Preferences(context: Context) : SessionRecord {
    private val preferences =
        context.getSharedPreferences("mastervpn-ikev2", Context.MODE_PRIVATE)

    override var session: String?
        get() = preferences.getString(SESSION, null)
        set(value) {
            // Written before this returns: the process can end at any time.
            check(preferences.edit().putString(SESSION, value).commit()) { "not written" }
        }

    override var alwaysOn: Boolean
        get() = preferences.getBoolean(ALWAYS_ON, false)
        set(value) {
            if (value != alwaysOn) preferences.edit().putBoolean(ALWAYS_ON, value).apply()
        }

    private companion object {
        const val SESSION = "session"
        const val ALWAYS_ON = "alwaysOn"
    }
}

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
private class AndroidClient(context: Context) : SystemClient {
    private val manager = context.getSystemService(VpnManager::class.java)

    override fun provision(plan: Ikev2Plan, secret: ByteArray): Boolean =
        manager.provisionVpnProfile(profile(plan, secret)) == null

    override fun start(): String = manager.startProvisionedVpnProfileSession()

    override fun state(): ClientState? =
        manager.provisionedVpnProfileState?.let {
            ClientState(it.state, it.sessionId, it.isAlwaysOn)
        }

    override fun stop() = manager.stopProvisionedVpnProfile()

    override fun delete() = manager.deleteProvisionedVpnProfile()

    override fun hasNetwork(): Boolean = Networks.hasOwnVpn()

    override fun network(): VpnNetwork? = Networks.ownVpn()

    /** Nothing may bypass the VPN: that is Android's default, said aloud. */
    private fun profile(plan: Ikev2Plan, secret: ByteArray): Ikev2VpnProfile =
        Ikev2VpnProfile.Builder(IkeTunnelConnectionParams(session(plan, secret), tunnel(plan)))
            .setMaxMtu(plan.maxMtu)
            .setMetered(false)
            .setBypassable(false)
            .build()

    /**
     * The server always has to prove [Ikev2Plan.remoteId], by a certificate
     * unless a pre-shared key does it. No `IKE_OPTION_*` is set, as the ones for
     * this would take less.
     */
    private fun session(plan: Ikev2Plan, secret: ByteArray): IkeSessionParams {
        val builder =
            IkeSessionParams.Builder()
                .setServerHostname(plan.serverAddress)
                .setRemoteIdentification(identification(plan.remoteId))
                .setLocalIdentification(identification(plan.localId))
        if (plan.username == null) {
            builder.setAuthPsk(secret)
        } else {
            val eap =
                EapSessionConfig.Builder()
                    .setEapIdentity(plan.username.toByteArray())
                    // Android takes the password as text only, which nobody can wipe.
                    .setEapMsChapV2Config(plan.username, String(secret, Charsets.UTF_8))
                    .build()
            builder.setAuthEap(plan.authority, eap)
        }
        plan.ikeProposals.forEach { proposal ->
            val offer = IkeSaProposal.Builder()
            proposal.encryption.forEach { (cipher, key) -> offer.addEncryptionAlgorithm(cipher, key) }
            proposal.integrity.forEach(offer::addIntegrityAlgorithm)
            proposal.prf.forEach(offer::addPseudorandomFunction)
            proposal.groups.forEach(offer::addDhGroup)
            builder.addIkeSaProposal(offer.build())
        }
        return builder.build()
    }

    private fun tunnel(plan: Ikev2Plan): TunnelModeChildSessionParams {
        val builder = TunnelModeChildSessionParams.Builder()
        plan.espProposals.forEach { proposal ->
            val offer = ChildSaProposal.Builder()
            proposal.encryption.forEach { (cipher, key) -> offer.addEncryptionAlgorithm(cipher, key) }
            proposal.integrity.forEach(offer::addIntegrityAlgorithm)
            proposal.groups.forEach(offer::addDhGroup)
            builder.addChildSaProposal(offer.build())
        }
        plan.selectors.forEach { builder.addOutboundTrafficSelectors(selector(it.first, it.last)) }
        plan.families.forEach { family ->
            val (number, first, last) =
                when (family) {
                    Family.IPV4 -> Triple(OsConstants.AF_INET, "0.0.0.0", "255.255.255.255")
                    Family.IPV6 -> Triple(OsConstants.AF_INET6, "::", ALL_ONES_IPV6)
                }
            builder.addInternalAddressRequest(number)
            builder.addInternalDnsServerRequest(number)
            // The device's side: the server narrows it to the address it gives.
            builder.addInboundTrafficSelectors(
                selector(InetAddress.getByName(first), InetAddress.getByName(last)),
            )
        }
        return builder.build()
    }

    private fun selector(first: InetAddress, last: InetAddress) =
        IkeTrafficSelector(0, LAST_PORT, first, last)

    private fun identification(identity: Ikev2Identity): IkeIdentification =
        when (identity.kind) {
            Ikev2Identity.Kind.NAME -> IkeFqdnIdentification(identity.value)
            Ikev2Identity.Kind.EMAIL -> IkeRfc822AddrIdentification(identity.value)
            Ikev2Identity.Kind.KEY_ID -> IkeKeyIdIdentification(identity.value.toByteArray())
            // A literal: nothing is looked up.
            Ikev2Identity.Kind.ADDRESS ->
                when (val address = InetAddress.getByName(identity.value)) {
                    is Inet4Address -> IkeIpv4AddrIdentification(address)
                    else -> IkeIpv6AddrIdentification(address as Inet6Address)
                }
        }

    private companion object {
        const val LAST_PORT = 65535
        const val ALL_ONES_IPV6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    }
}
