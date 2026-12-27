package app.mastervpn.vpn

import org.json.JSONObject

/** `SystemVpnEvent` of `crates/service/src/mobile/system_ikev2.rs`. */
internal data class VpnEvent(val kind: Kind, val code: Int = 0, val recoverable: Boolean = false) {
    enum class Kind { IKE, NETWORK, DEACTIVATED }

    fun toJson(): JSONObject =
        when (kind) {
            Kind.IKE -> error("ike")
            Kind.NETWORK -> error("network")
            Kind.DEACTIVATED -> JSONObject().put("kind", "deactivated")
        }

    private fun error(kind: String) =
        JSONObject().put("kind", kind).put("code", code).put("recoverable", recoverable)

    companion object {
        // Of `VpnManager`, which older versions of Android do not have.
        const val ACTION = "android.net.action.VPN_MANAGER_EVENT"
        const val IKE_ERROR = "android.net.category.EVENT_IKE_ERROR"
        const val NETWORK_ERROR = "android.net.category.EVENT_NETWORK_ERROR"
        const val DEACTIVATED_BY_USER = "android.net.category.EVENT_DEACTIVATED_BY_USER"
        const val EXTRA_SESSION_KEY = "android.net.extra.SESSION_KEY"
        const val EXTRA_ERROR_CLASS = "android.net.extra.ERROR_CLASS"
        const val EXTRA_ERROR_CODE = "android.net.extra.ERROR_CODE"

        /** `ERROR_CLASS_RECOVERABLE`; 1 is the other one. */
        const val RECOVERABLE = 2

        /** `null` for one that changes nothing for a session, or without a code. */
        fun of(categories: Set<String>, errorClass: Int, errorCode: Int?): VpnEvent? {
            val kind =
                when {
                    DEACTIVATED_BY_USER in categories -> return VpnEvent(Kind.DEACTIVATED)
                    IKE_ERROR in categories -> Kind.IKE
                    NETWORK_ERROR in categories -> Kind.NETWORK
                    else -> return null
                }
            return errorCode?.let { VpnEvent(kind, it, errorClass == RECOVERABLE) }
        }
    }
}
