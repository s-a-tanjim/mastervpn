package app.pyxis.vpn

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.annotation.RequiresApi
import java.net.InetAddress
import org.json.JSONArray
import org.json.JSONObject

/** The first Android that keeps an app from the local network without the user's leave. */
internal const val LOCAL_NETWORK_SINCE = 37

internal fun localNetworkDenied(context: Context): Boolean =
    Build.VERSION.SDK_INT >= LOCAL_NETWORK_SINCE &&
        context.checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) !=
            PackageManager.PERMISSION_GRANTED

/** One network under the VPN. */
internal data class KnownNetwork(
    val id: Long,
    /** Android reached the Internet over it. */
    val validated: Boolean,
    val kind: Kind,
    /** The device's own, with their prefix lengths. */
    val addresses: List<String>,
    /** What apps use on it without a VPN. */
    val dnsServers: List<String> = emptyList(),
    val searchDomains: List<String> = emptyList(),
    val interfaceName: String? = null,
) {
    /** In the order Android prefers them. */
    enum class Kind { ETHERNET, WIFI, OTHER, CELLULAR }
}

/**
 * The one apps use without a VPN. Android tells an app under a VPN only of the
 * VPN, so this follows its order.
 */
internal fun preferred(networks: Collection<KnownNetwork>): KnownNetwork? =
    networks.minWithOrNull(
        compareByDescending<KnownNetwork> { it.validated }.thenBy { it.kind }.thenBy { it.id },
    )

/** `Underlying` of `crates/service/src/mobile/host.rs`. */
internal data class Underlying(
    val addresses: List<String>,
    val online: Boolean,
    val dnsServers: List<String> = emptyList(),
    val searchDomains: List<String> = emptyList(),
    val interfaceName: String? = null,
    /** `Network.getNetworkHandle`. */
    val handle: Long? = null,
    /** The user named a provider in Android's Private DNS, on whatever network. */
    val privateDns: Boolean = false,
    /** Android keeps this app from every host in the device's own networks. */
    val localNetworkDenied: Boolean = false,
) {
    fun toJson(): String =
        JSONObject()
            .put("addresses", JSONArray(addresses))
            .put("online", online)
            .put("dnsServers", JSONArray(dnsServers))
            .put("searchDomains", JSONArray(searchDomains))
            // Nothing is put for null.
            .put("interface", interfaceName)
            .put("handle", handle)
            .put("privateDns", privateDns)
            .put("localNetworkDenied", localNetworkDenied)
            .toString()

    companion object {
        fun of(network: KnownNetwork?, privateDns: Boolean): Underlying =
            if (network == null) {
                Underlying(emptyList(), online = false, privateDns = privateDns)
            } else {
                Underlying(
                    network.addresses,
                    online = true,
                    network.dnsServers,
                    network.searchDomains,
                    network.interfaceName,
                    network.id,
                    privateDns,
                )
            }
    }
}

/**
 * Whether the user named a provider in Private DNS. Each network tells of this
 * setting of the whole phone, by the provider's name in [providers]; without a
 * network its [last] state holds.
 */
internal fun namesProvider(providers: Collection<String?>, last: Boolean): Boolean =
    if (providers.isEmpty()) last else providers.any { it != null }

/**
 * Whether a route of this `RouteInfo.RTN_*` carries packets, or refuses them. No
 * other type counts as either: one of them sends packets on to the routes
 * outside the VPN.
 */
internal fun isCarried(type: Int): Boolean =
    when (type) {
        RouteInfo.RTN_UNICAST -> true
        RouteInfo.RTN_UNREACHABLE -> false
        else -> error("a route of type $type")
    }

/** Of `LinkProperties.getDomains`, one text for all. */
internal fun searchDomains(domains: String?): List<String> =
    domains.orEmpty().split(' ', ',').filter(String::isNotBlank)

/** Watches the networks under the VPN for as long as the process runs. */
internal object Networks : ConnectivityManager.NetworkCallback() {
    private const val GONE_MILLIS = 3_000L
    private const val GONE_POLL_MILLIS = 50L

    private val capabilities = HashMap<Network, NetworkCapabilities>()
    private val links = HashMap<Network, LinkProperties>()
    private var current = Underlying(emptyList(), online = false)
    private lateinit var connectivity: ConnectivityManager

    fun watch(context: Context) {
        connectivity = context.getSystemService(ConnectivityManager::class.java)
        // A request leaves VPNs out unless it says otherwise.
        val request =
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
        connectivity.registerNetworkCallback(request, this)
    }

    @Synchronized
    fun underlying(): Underlying = current

    override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
        update { this.capabilities[network] = capabilities }

    override fun onLinkPropertiesChanged(network: Network, link: LinkProperties) =
        update { links[network] = link }

    override fun onLost(network: Network) = update {
        capabilities.remove(network)
        links.remove(network)
    }

    private fun update(change: () -> Unit) {
        val hasMoved =
            synchronized(this) {
                change()
                val before = current
                val providers = links.values.map { it.privateDnsServerName }
                current =
                    Underlying.of(
                        preferred(capabilities.keys.mapNotNull(::known)),
                        namesProvider(providers, before.privateDns),
                    )
                current != before
            }
        if (hasMoved) NativeBridge.tellNetworkChanged()
    }

    private fun known(network: Network): KnownNetwork? {
        val capabilities = capabilities[network] ?: return null
        val link = links[network] ?: return null
        val kind =
            when {
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ->
                    KnownNetwork.Kind.ETHERNET
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ->
                    KnownNetwork.Kind.WIFI
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                    KnownNetwork.Kind.CELLULAR
                else -> KnownNetwork.Kind.OTHER
            }
        return KnownNetwork(
            network.networkHandle,
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            kind,
            link.linkAddresses.map { "${literal(it.address)}/${it.prefixLength}" },
            link.dnsServers.map(::literal),
            searchDomains(link.domains),
            link.interfaceName,
        )
    }

    /** Without the interface that Java adds to a link-local address. */
    private fun literal(address: InetAddress): String =
        address.hostAddress.orEmpty().substringBefore('%')

    /** Waits, not forever, until no VPN has one of these [addresses]. */
    fun awaitGone(addresses: List<Prefix>) {
        val ours = addresses.map { InetAddress.getByName(it.address) }.toSet()
        val deadline = SystemClock.elapsedRealtime() + GONE_MILLIS
        while (vpnHas(ours) && SystemClock.elapsedRealtime() < deadline) {
            Thread.sleep(GONE_POLL_MILLIS)
        }
    }

    private fun vpnHas(addresses: Set<InetAddress>): Boolean =
        vpns().any { (_, link) -> link.linkAddresses.any { it.address in addresses } }

    // A callback would have to be registered, and awaited, for every release.
    @Suppress("DEPRECATION")
    private fun vpns(): List<Pair<NetworkCapabilities, LinkProperties>> =
        connectivity.allNetworks.mapNotNull { network ->
            val capabilities = connectivity.getNetworkCapabilities(network)
            val link = connectivity.getLinkProperties(network)
            if (
                link != null &&
                    capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            ) {
                capabilities to link
            } else {
                null
            }
        }

    /** This app's VPN. Android names the owner of a VPN to that app alone. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun ownLink(): LinkProperties? =
        vpns()
            .firstOrNull { (capabilities, _) -> capabilities.ownerUid == Process.myUid() }
            ?.second

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun hasOwnVpn(): Boolean = ownLink() != null

    /** Fails for a route of a kind that this app does not know. */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun ownVpn(): VpnNetwork? {
        val link = ownLink() ?: return null
        return VpnNetwork(
            addresses = link.linkAddresses.map { "${literal(it.address)}/${it.prefixLength}" },
            routes =
                link.routes.map {
                    val network = it.destination
                    VpnRoute(
                        "${literal(network.address)}/${network.prefixLength}",
                        carried = isCarried(it.type),
                    )
                },
            dnsServers = link.dnsServers.map(::literal),
        )
    }
}
