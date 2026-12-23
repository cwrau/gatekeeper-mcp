package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.PinUnlock
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.ProviderException
import java.security.PublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

class StoredPin(val blob: ByteArray, val name: String, val triesAtUse: Int?)

class PinUnusableException : IllegalStateException("the saved PIN cannot be read")

interface PinStore {
    fun load(): Map<String, StoredPin>
    fun put(serial: String, pin: StoredPin)
    fun remove(serial: String)
}

interface PinKeys {
    fun publicKey(serial: String): PublicKey
    fun opener(serial: String): Cipher?
    fun delete(serial: String)
}

object CardSerial {
    private val SERIAL = Regex("^[0-9A-F]{8}$")

    fun of(serial: Int): String? = if (serial < 0) null else of(serial.toString().padStart(8, '0'))

    fun of(serial: String): String? = serial.takeIf { SERIAL.matches(it) }
}

object PinSeal {
    const val TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    val SPEC = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    fun encrypt(key: PublicKey, plain: ByteArray): ByteArray {
        val soft = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(key.encoded))
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, soft, SPEC) }.doFinal(plain)
    }
}

class PinVault(private val store: PinStore, private val keys: PinKeys) {
    fun all(): Map<String, StoredPin> = store.load()

    fun has(serial: String): Boolean = serial in store.load()

    @Synchronized
    fun usable(serial: String, triesLeft: Int): Boolean {
        val p = store.load()[serial] ?: return false
        if (p.triesAtUse == null || triesLeft >= p.triesAtUse) return true
        forget(serial)
        return false
    }

    fun seal(serial: String, padded: ByteArray, name: String): StoredPin {
        require(padded.size == PinUnlock.PAD_LEN) { "invalid PIN" }
        val plain = binding(serial) + padded
        try {
            return StoredPin(PinSeal.encrypt(keys.publicKey(serial), plain), name, null)
        } finally {
            plain.fill(0)
        }
    }

    @Synchronized
    fun opener(serial: String): Cipher? {
        if (!has(serial)) return null
        val c = keys.opener(serial)
        if (c == null) forget(serial)
        return c
    }

    @Synchronized
    fun open(serial: String, cipher: Cipher): ByteArray {
        val p = store.load()[serial] ?: throw PinUnusableException()
        val plain = try {
            cipher.doFinal(p.blob)
        } catch (_: GeneralSecurityException) {
            unusable(serial)
        } catch (_: ProviderException) {
            unusable(serial)
        }
        try {
            val head = binding(serial)
            if (plain.size != head.size + PinUnlock.PAD_LEN || !MessageDigest.isEqual(head, plain.copyOf(head.size))) unusable(serial)
            return plain.copyOfRange(head.size, plain.size)
        } finally {
            plain.fill(0)
        }
    }

    private fun unusable(serial: String): Nothing {
        forget(serial)
        throw PinUnusableException()
    }

    @Synchronized
    fun using(serial: String, triesLeft: Int) {
        val p = store.load()[serial] ?: return
        store.put(serial, StoredPin(p.blob, p.name, triesLeft))
    }

    @Synchronized
    fun worked(serial: String, candidate: StoredPin?) {
        val p = candidate ?: store.load()[serial] ?: return
        store.put(serial, StoredPin(p.blob, p.name, null))
    }

    fun wrong(serial: String) = forget(serial)

    @Synchronized
    fun forget(serial: String) {
        store.remove(serial)
        keys.delete(serial)
    }

    fun forgetAll() {
        for (serial in store.load().keys) forget(serial)
    }

    private fun binding(serial: String): ByteArray = MessageDigest.getInstance("SHA-256").digest("gatekeeper saved pin v1\u0000$serial".toByteArray(Charsets.UTF_8))
}
