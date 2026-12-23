package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.PinUnlock
import de.cwrau.gatekeeper.api.PinView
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

class StoredPin(val blob: ByteArray, val name: String, val unsettled: Boolean = false, val forgets: Int = 0)

enum class PinUse {
    ACCEPTED,
    REFUSED,
    NOT_REFUSED,
    UNKNOWN,
    ;

    companion object {
        fun of(v: PinView, triesBefore: Int): PinUse {
            val after = v.triesAfter
            return when {
                v.state == PinUnlock.STATE_WRONG_PIN -> REFUSED
                v.state == PinUnlock.STATE_UNLOCKED && v.pinUsed == true -> ACCEPTED
                v.pinUsed == false -> NOT_REFUSED
                v.pinUsed == true && after != null && after >= triesBefore -> NOT_REFUSED
                else -> UNKNOWN
            }
        }
    }
}

class PinUnusableException : IllegalStateException("the saved PIN cannot be read")

interface PinStore {
    fun load(): Map<String, StoredPin>
    fun put(serial: String, pin: StoredPin)
    fun remove(serial: String)
    fun clear()
}

interface PinKeys {
    fun publicKey(serial: String): PublicKey
    fun opener(serial: String): Cipher?
    fun delete(serial: String)
    fun deleteAll()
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
    private val inUse = HashSet<String>()
    private var forgets = 0

    fun all(): Map<String, StoredPin> = store.load()

    fun has(serial: String): Boolean = serial in store.load()

    @Synchronized
    fun usable(serial: String): Boolean {
        val p = store.load()[serial] ?: return false
        if (serial in inUse) return false
        if (!p.unsettled) return true
        forget(serial)
        return false
    }

    @Synchronized
    fun seal(serial: String, padded: ByteArray, name: String): StoredPin {
        require(padded.size == PinUnlock.PAD_LEN) { "invalid PIN" }
        val plain = binding(serial) + padded
        try {
            return StoredPin(PinSeal.encrypt(keys.publicKey(serial), plain), name, forgets = forgets)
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
    fun using(serial: String) {
        val p = store.load()[serial] ?: return
        store.put(serial, StoredPin(p.blob, p.name, unsettled = true))
        inUse.add(serial)
    }

    @Synchronized
    fun settle(serial: String, use: PinUse) {
        inUse.remove(serial)
        when (use) {
            PinUse.ACCEPTED, PinUse.NOT_REFUSED -> store.load()[serial]?.let { store.put(serial, StoredPin(it.blob, it.name)) }
            PinUse.REFUSED -> forget(serial)
            PinUse.UNKNOWN -> Unit
        }
    }

    @Synchronized
    fun release(serial: String, use: PinUse) {
        if (serial in inUse) settle(serial, use)
    }

    @Synchronized
    fun keep(serial: String, candidate: StoredPin): Boolean {
        if (candidate.forgets != forgets) return false
        inUse.remove(serial)
        store.put(serial, StoredPin(candidate.blob, candidate.name))
        return true
    }

    @Synchronized
    fun forget(serial: String) {
        forgets++
        inUse.remove(serial)
        store.remove(serial)
        keys.delete(serial)
    }

    @Synchronized
    fun forgetAll() {
        forgets++
        inUse.clear()
        store.clear()
        keys.deleteAll()
    }

    private fun binding(serial: String): ByteArray = MessageDigest.getInstance("SHA-256").digest("gatekeeper saved pin v1\u0000$serial".toByteArray(Charsets.UTF_8))
}
