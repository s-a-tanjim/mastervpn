package app.mastervpn.vpn

import java.io.File
import java.security.KeyStore
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthoritiesTest {
    private val fixtures = File("../../../tests/fixtures/sstp")

    private fun certificate(name: String): Certificate =
        File(fixtures, name).inputStream().use {
            CertificateFactory.getInstance("X.509").generateCertificate(it)
        }

    private fun store(vararg entries: Pair<String, String>) =
        KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            entries.forEach { (alias, name) -> setCertificateEntry(alias, certificate(name)) }
        }

    @Test
    fun onlyAndroidsOwnAuthoritiesAreHandedOver() {
        val pem =
            pemOfSystemAuthorities(
                store("system:1a2b3c4d.0" to "ca.crt", "user:5e6f7a8b.0" to "other-ca.crt"),
            )
        val lines = pem.trim().lines()
        assertEquals("-----BEGIN CERTIFICATE-----", lines.first())
        assertEquals("-----END CERTIFICATE-----", lines.last())
        // Rust takes any length of line.
        assertEquals(3, lines.size)
        assertArrayEquals(certificate("ca.crt").encoded, Base64.getDecoder().decode(lines[1]))
    }

    @Test
    fun anAddedAuthorityIsNoticed() {
        val own = "system:1a2b3c4d.0" to "ca.crt"
        assertFalse(hasAddedAuthorities(store()))
        assertFalse(hasAddedAuthorities(store(own)))
        assertTrue(hasAddedAuthorities(store(own, "user:5e6f7a8b.0" to "other-ca.crt")))
    }

    @Test
    fun withoutAnyThereIsNothingToTrust() {
        assertEquals("", pemOfSystemAuthorities(store("user:5e6f7a8b.0" to "ca.crt")))
    }
}
