package app.mastervpn.vpn

import java.security.KeyStore
import java.util.Base64

/** How `AndroidCAStore` names Android's own authorities. */
private const val SYSTEM = "system:"

/** Those that the user or an administrator added. */
private const val ADDED = "user:"

/**
 * Whether [store] has an authority that Android itself did not bring. Android's
 * IKEv2 client takes the word of any for a server whose profile names none.
 */
internal fun hasAddedAuthorities(store: KeyStore): Boolean =
    store.aliases().asSequence().any { it.startsWith(ADDED) }

internal fun authorities(): KeyStore = KeyStore.getInstance("AndroidCAStore").apply { load(null) }

/**
 * The certificate authorities in [store] that Android trusts for every app, as
 * PEM for Rust. The ones that the user turned off are not in the store. Those
 * the user or an administrator added are left out, as Android leaves them out
 * for an app that does not ask for them.
 */
internal fun pemOfSystemAuthorities(store: KeyStore): String =
    buildString {
        for (alias in store.aliases()) {
            if (!alias.startsWith(SYSTEM)) continue
            // Null for one that was turned off meanwhile.
            val certificate = store.getCertificate(alias) ?: continue
            appendLine("-----BEGIN CERTIFICATE-----")
            appendLine(Base64.getEncoder().encodeToString(certificate.encoded))
            appendLine("-----END CERTIFICATE-----")
        }
    }
