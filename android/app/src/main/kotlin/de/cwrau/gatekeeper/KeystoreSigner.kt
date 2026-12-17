package de.cwrau.gatekeeper

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import de.cwrau.gatekeeper.api.RequestSigner
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class KeystoreSigner private constructor(private val key: PrivateKey, override val publicKeyDer: ByteArray) : RequestSigner {
    override fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(message)
            sign()
        }

    companion object {
        private const val ALIAS = "gatekeeper-device"

        private fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        fun load(): KeystoreSigner? {
            val ks = store()
            val k = ks.getKey(ALIAS, null) as? PrivateKey ?: return null
            return KeystoreSigner(k, ks.getCertificate(ALIAS).publicKey.encoded)
        }

        fun fresh(): KeystoreSigner {
            store().deleteEntry(ALIAS)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    generate(strongBox = true)
                } catch (e: ProviderException) {
                    generate(strongBox = false)
                }
            } else {
                generate(strongBox = false)
            }
            return load() ?: throw IllegalStateException("the device key could not be created")
        }

        fun delete() {
            store().deleteEntry(ALIAS)
        }

        private fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                initialize(spec.build())
                generateKeyPair()
            }
        }
    }
}
