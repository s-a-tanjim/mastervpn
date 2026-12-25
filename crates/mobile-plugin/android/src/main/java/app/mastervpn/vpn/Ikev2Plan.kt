package app.mastervpn.vpn

import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** `Identity` of `crates/core/src/remote_access/system_ikev2.rs`. */
internal data class Ikev2Identity(val kind: Kind, val value: String) {
    enum class Kind { NAME, ADDRESS, EMAIL, KEY_ID }

    companion object {
        fun parse(json: JSONObject): Ikev2Identity {
            val kind =
                when (val kind = json.getString("kind")) {
                    "name" -> Kind.NAME
                    "address" -> Kind.ADDRESS
                    "email" -> Kind.EMAIL
                    "keyId" -> Kind.KEY_ID
                    else -> throw IllegalArgumentException("identity $kind")
                }
            return Ikev2Identity(kind, json.getString("value"))
        }
    }
}

/** In the numbers of Android's `SaProposal`, which are IANA's for IKEv2. */
internal data class Ikev2Proposal(
    /** Each with the length of its key. */
    val encryption: List<Pair<Int, Int>>,
    val integrity: List<Int>,
    /** None for ESP. */
    val prf: List<Int>,
    val groups: List<Int>,
) {
    companion object {
        /** `ENCRYPTION_ALGORITHM_*`. */
        private val CIPHERS =
            mapOf(
                "aesCbc" to 12,
                "aesCtr" to 13,
                "aesGcm8" to 18,
                "aesGcm12" to 19,
                "aesGcm16" to 20,
                "chacha20Poly1305" to 28,
            )

        /** `INTEGRITY_ALGORITHM_*`: HMAC with 96, 128, 192 and 256 bits, and the two of AES. */
        private val INTEGRITY =
            mapOf(
                "sha1" to 2,
                "sha256" to 12,
                "sha384" to 13,
                "sha512" to 14,
                "aesXcbc" to 5,
                "aesCmac" to 8,
            )

        /** `PSEUDORANDOM_FUNCTION_*`. */
        private val PRFS =
            mapOf(
                "sha1" to 2,
                "sha256" to 5,
                "sha384" to 6,
                "sha512" to 7,
                "aesXcbc" to 4,
                "aesCmac" to 8,
            )

        /** `DH_GROUP_*`. */
        private val GROUPS =
            mapOf(
                "modp1536" to 5,
                "modp2048" to 14,
                "modp3072" to 15,
                "modp4096" to 16,
                "curve25519" to 31,
            )

        fun parse(json: JSONObject): Ikev2Proposal {
            // A name without a number fails: nothing is left out.
            fun numbers(name: String, known: Map<String, Int>) =
                json.getJSONArray(name).texts().map(known::getValue)
            val encryption = json.getJSONArray("encryption")
            return Ikev2Proposal(
                encryption =
                    List(encryption.length()) {
                        val cipher = encryption.getJSONArray(it)
                        CIPHERS.getValue(cipher.getString(0)) to cipher.getInt(1)
                    },
                integrity = numbers("integrity", INTEGRITY),
                prf = if (json.has("prf")) numbers("prf", PRFS) else emptyList(),
                groups = numbers("groups", GROUPS),
            )
        }
    }
}

/** All addresses from [first] to [last], which are literals. */
internal data class Ikev2Selector(val first: InetAddress, val last: InetAddress) {
    val family = familyOf(first.hostAddress.orEmpty())
}

/** `Ikev2Settings` of `crates/service/src/mobile/system_ikev2.rs`, without the secret. */
internal data class Ikev2Plan(
    val serverAddress: String,
    val remoteId: Ikev2Identity,
    val localId: Ikev2Identity,
    /** `null` where a pre-shared key proves both sides. */
    val username: String?,
    /** `null` where Android's own authorities vouch for the server. */
    val authority: X509Certificate?,
    val ikeProposals: List<Ikev2Proposal>,
    val espProposals: List<Ikev2Proposal>,
    val selectors: List<Ikev2Selector>,
    val maxMtu: Int,
) {
    /** What the server is asked an address and a DNS server for. */
    val families: Set<Family> = selectors.map { it.family }.toSet()

    /** Whether the server's certificate counts by any authority Android has. */
    val takesAnyAuthority: Boolean = username != null && authority == null

    companion object {
        fun parse(text: String): Ikev2Plan {
            val json = JSONObject(text)
            val auth = json.getJSONObject("auth")
            val username =
                when (val kind = auth.getString("kind")) {
                    "eapMschapv2" -> auth.getString("username")
                    "psk" -> null
                    else -> throw IllegalArgumentException("sign-in $kind")
                }
            return Ikev2Plan(
                serverAddress = json.getString("serverAddress"),
                remoteId = Ikev2Identity.parse(json.getJSONObject("remoteId")),
                localId = Ikev2Identity.parse(json.getJSONObject("localId")),
                username = username,
                authority =
                    if (json.isNull("caCertificate")) {
                        null
                    } else {
                        certificate(json.getString("caCertificate"))
                    },
                ikeProposals = json.getJSONArray("ikeProposals").each(Ikev2Proposal::parse),
                espProposals = json.getJSONArray("espProposals").each(Ikev2Proposal::parse),
                selectors =
                    json.getJSONArray("selectors").each {
                        Ikev2Selector(
                            InetAddress.getByName(it.getString("first")),
                            InetAddress.getByName(it.getString("last")),
                        )
                    },
                maxMtu = json.getInt("maxMtu"),
            )
        }

        private fun certificate(base64: String): X509Certificate =
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(base64)))
                as X509Certificate

        private fun <T> JSONArray.each(read: (JSONObject) -> T): List<T> =
            List(length()) { read(getJSONObject(it)) }
    }
}
