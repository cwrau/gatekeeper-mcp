package de.cwrau.gatekeeper

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import de.cwrau.gatekeeper.api.RequestSigner
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class AuthorizedSigner(private val signature: Signature, override val publicKeyDer: ByteArray) : RequestSigner {
    private var used = false

    @Synchronized
    override fun sign(message: ByteArray): ByteArray {
        check(!used) { "the confirmation was already used" }
        used = true
        signature.update(message)
        return signature.sign()
    }
}

object ConfirmKey {
    private const val ALIAS = "gatekeeper-confirm"

    val supported: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

    private fun store(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun publicKeyDer(): ByteArray? = store().getCertificate(ALIAS)?.publicKey?.encoded

    fun fresh(): ByteArray? {
        delete()
        if (!supported) return null
        try {
            generate(strongBox = true)
        } catch (_: ProviderException) {
            generate(strongBox = false)
        }
        return publicKeyDer() ?: throw IllegalStateException("the confirmation key could not be created")
    }

    fun delete() {
        store().deleteEntry(ALIAS)
    }

    fun signature(): Signature? {
        val k = store().getKey(ALIAS, null) as? PrivateKey ?: return null
        return Signature.getInstance("SHA256withECDSA").apply { initSign(k) }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setIsStrongBoxBacked(strongBox)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(spec.build())
            generateKeyPair()
        }
    }
}
