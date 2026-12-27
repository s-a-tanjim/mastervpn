package app.mastervpn.vpn

import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Seals profile secrets with one key that the Android Keystore made and never
 * hands out. It works without a screen lock and while the phone is locked.
 */
internal object Vault {
    private const val STORE = "AndroidKeyStore"
    private const val KEY = "app.mastervpn.vault"

    fun seal(context: ByteArray, plain: ByteArray): ByteArray =
        Sealed.seal(key() ?: makeKey(), context, plain)

    fun open(context: ByteArray, sealed: ByteArray): ByteArray =
        Sealed.open(checkNotNull(key()) { "The vault has no key" }, context, sealed)

    private fun key(): SecretKey? =
        KeyStore.getInstance(STORE).apply { load(null) }.getKey(KEY, null) as SecretKey?

    /** Never in place of a key: what that one sealed would be lost. */
    @Synchronized
    private fun makeKey(): SecretKey {
        key()?.let { return it }
        val hasStrongBox =
            ProcessStart.context.packageManager.hasSystemFeature(
                PackageManager.FEATURE_STRONGBOX_KEYSTORE,
            )
        if (hasStrongBox) {
            try {
                return generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // It has one, without AES-256 or without room.
            }
        }
        return generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val specification =
            KeyGenParameterSpec.Builder(KEY, purposes)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setIsStrongBoxBacked(strongBox)
                .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
            .apply { init(specification) }
            .generateKey()
    }
}
