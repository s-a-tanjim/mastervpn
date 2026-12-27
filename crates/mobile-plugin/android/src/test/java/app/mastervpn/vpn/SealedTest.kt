package app.mastervpn.vpn

import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

/** With a key in memory; the Keystore's own is used the same way. */
class SealedTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val context = "profiles/a".toByteArray()
    private val secret = "a secret".toByteArray()

    @Test
    fun whatWasSealedOpens() {
        for (plain in listOf(secret, ByteArray(0), ByteArray(300_000) { it.toByte() })) {
            assertArrayEquals(plain, Sealed.open(key, context, Sealed.seal(key, context, plain)))
        }
    }

    @Test
    fun theSameSecretIsNeverSealedAlike() {
        val first = Sealed.seal(key, context, secret)
        assertFalse(first.contentEquals(Sealed.seal(key, context, secret)))
    }

    @Test
    fun anotherSlotOrAChangedByteDoesNotOpen() {
        val sealed = Sealed.seal(key, context, secret)
        assertThrows(GeneralSecurityException::class.java) {
            Sealed.open(key, "profiles/b".toByteArray(), sealed)
        }
        for (index in 1 until sealed.size) {
            val changed = sealed.copyOf().also { it[index] = (it[index] + 1).toByte() }
            assertThrows(GeneralSecurityException::class.java) {
                Sealed.open(key, context, changed)
            }
        }
    }

    @Test
    fun otherVersionsAndShortFilesAreRefused() {
        val sealed = Sealed.seal(key, context, secret)
        for (bad in
            listOf(
                ByteArray(0),
                sealed.copyOf(28),
                sealed.copyOf().also { it[0] = 2 },
            )) {
            assertThrows(IllegalArgumentException::class.java) { Sealed.open(key, context, bad) }
        }
    }
}
