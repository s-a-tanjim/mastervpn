package app.mastervpn.vpn

import org.json.JSONArray
import org.json.JSONObject

/** The value without the order of its names, for a comparison. */
fun plain(value: Any?): Any? =
    when (value) {
        is JSONObject -> value.keys().asSequence().associateWith { plain(value.opt(it)) }
        is JSONArray -> List(value.length()) { plain(value.opt(it)) }
        else -> value
    }
