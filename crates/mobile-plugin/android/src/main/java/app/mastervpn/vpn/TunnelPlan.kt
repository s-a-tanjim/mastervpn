package app.mastervpn.vpn

import org.json.JSONArray
import org.json.JSONObject

/** IPv6 does not work on an interface with a smaller MTU. */
internal const val IPV6_MIN_MTU = 1280

internal enum class Family { IPV4, IPV6 }

/** An address, with a prefix length, as Rust writes them: `192.0.2.0/24`. */
internal data class Prefix(val address: String, val length: Int) {
    val family = familyOf(address)

    companion object {
        fun parse(text: String): Prefix =
            Prefix(text.substringBefore('/'), text.substringAfter('/').toInt())
    }
}

internal fun familyOf(address: String): Family =
    if (':' in address) Family.IPV6 else Family.IPV4

/** `TunnelSettings` of `crates/service/src/mobile/host.rs`. */
internal data class TunnelSettings(
    val addresses: List<Prefix>,
    val routes: List<Prefix>,
    val blocked: List<Prefix>,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val mtu: Int,
    /** `null` where the VPN is for every app. */
    val apps: AppRules? = null,
) {
    companion object {
        fun parse(json: String): TunnelSettings {
            val settings = JSONObject(json)
            fun texts(name: String) = settings.getJSONArray(name).texts()
            return TunnelSettings(
                addresses = texts("addresses").map(Prefix::parse),
                routes = texts("routes").map(Prefix::parse),
                blocked = texts("blocked").map(Prefix::parse),
                dnsServers = texts("dnsServers"),
                searchDomains = texts("searchDomains"),
                mtu = settings.getInt("mtu"),
                apps = settings.optJSONObject("apps")?.let(AppRules::parse),
            )
        }
    }
}

internal fun JSONArray.texts(): List<String> = List(length()) { getString(it) }

/** What `VpnService.Builder` is told, call by call. */
internal data class TunnelPlan(
    val addresses: List<Prefix>,
    val routes: List<Prefix>,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val mtu: Int,
    /** Families that keep working outside the VPN: `allowFamily`. */
    val untouched: Set<Family>,
    val apps: AppRules?,
)

/**
 * Android makes a family unreachable that the builder heard nothing of, and
 * lets one pass the VPN after `allowFamily`. A family with an address, route
 * or DNS server only has its routes in the VPN. So, for each family:
 *
 * - the settings carry some of it: all its networks are routes, the blocked
 *   ones too, whose packets Rust drops;
 * - they only block some of it: the builder hears nothing of it and Android
 *   refuses all of it. A route into a VPN without an address of the family
 *   could fail to be set, and would then leak;
 * - they name nothing of it: it is untouched, as on a desktop.
 */
internal fun planTunnel(settings: TunnelSettings): TunnelPlan {
    val carried =
        (settings.addresses + settings.routes).map { it.family }.toSet() +
            settings.dnsServers.map(::familyOf)
    val blocked = settings.blocked.map { it.family }.toSet()
    require(Family.IPV6 !in carried || settings.mtu >= IPV6_MIN_MTU) {
        "IPv6 needs an MTU of at least $IPV6_MIN_MTU"
    }
    return TunnelPlan(
        addresses = settings.addresses,
        routes = settings.routes + settings.blocked.filter { it.family in carried },
        dnsServers = settings.dnsServers,
        searchDomains = settings.searchDomains,
        mtu = settings.mtu,
        untouched = Family.entries.toSet() - carried - blocked,
        apps = settings.apps,
    )
}
