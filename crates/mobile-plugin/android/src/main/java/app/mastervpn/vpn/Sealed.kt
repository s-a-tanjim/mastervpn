package app.mastervpn.vpn

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The form of a sealed secret: a version byte, the IV, and the AES-256-GCM
 * ciphertext with its tag. The version and the context, which says what is
 * sealed, are authenticated with it.
 */
internal object Sealed {
    private const val VERSION: Byte = 1
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val CIPHER = "AES/GCM/NoPadding"

    fun seal(key: SecretKey, context: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(CIPHER)
        // The provider makes a random IV for each call.
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == IV_BYTES) { "Unexpected IV length" }
        cipher.updateAAD(byteArrayOf(VERSION))
        cipher.updateAAD(context)
        return byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(plain)
    }

    fun open(key: SecretKey, context: ByteArray, sealed: ByteArray): ByteArray {
        val start = 1 + IV_BYTES
        require(sealed.size >= start + TAG_BITS / 8 && sealed[0] == VERSION) {
            "Not a sealed secret"
        }
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 1, IV_BYTES))
        cipher.updateAAD(byteArrayOf(VERSION))
        cipher.updateAAD(context)
        return cipher.doFinal(sealed, start, sealed.size - start)
    }
}
