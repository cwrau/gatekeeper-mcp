package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.PinUnlock
import de.cwrau.gatekeeper.api.PinView
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import javax.crypto.Cipher

class PinVaultTest {
    private class MemoryStore : PinStore {
        val entries = LinkedHashMap<String, StoredPin>()
        override fun load(): Map<String, StoredPin> = LinkedHashMap(entries)
        override fun put(serial: String, pin: StoredPin) {
            entries[serial] = pin
        }

        override fun remove(serial: String) {
            entries.remove(serial)
        }

        override fun clear() = entries.clear()
    }

    private class SoftKeys : PinKeys {
        val keys = HashMap<String, KeyPair>()
        val dead = HashSet<String>()
        override fun publicKey(serial: String): PublicKey {
            if (serial in dead) {
                keys.remove(serial)
                dead.remove(serial)
            }
            return keys.getOrPut(serial) { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }.public
        }

        override fun opener(serial: String): Cipher? {
            val k = keys[serial] ?: return null
            return if (serial in dead) null else Cipher.getInstance(PinSeal.TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, k.private, PinSeal.SPEC) }
        }

        override fun delete(serial: String) {
            keys.remove(serial)
        }

        override fun deleteAll() = keys.clear()
    }

    private val store = MemoryStore()
    private val keys = SoftKeys()
    private val vault = PinVault(store, keys)
    private val card = "12345678"
    private val other = "87654321"

    private fun remember(serial: String, pin: String, name: String = "") = vault.keep(serial, vault.seal(serial, PinUnlock.pad(pin.toCharArray()), name))

    private fun open(serial: String): String = String(PinUnlock.unpad(vault.open(serial, vault.opener(serial)!!)))

    @Test
    fun aPinIsKeptOnlyAfterItWorked() {
        val c = vault.seal(card, PinUnlock.pad("pä\$€123".toCharArray()), "work")
        assertFalse(vault.has(card))
        vault.keep(card, c)
        assertTrue(vault.has(card))
        assertEquals("work", vault.all().getValue(card).name)
        assertEquals("pä\$€123", open(card))
    }

    @Test
    fun theStoredFormHasNoPlainPin() {
        remember(card, "abcdef99")
        assertFalse(String(store.entries.getValue(card).blob, Charsets.ISO_8859_1).contains("abcdef99"))
        assertEquals(256, store.entries.getValue(card).blob.size)
    }

    @Test
    fun aWrongPinIsForgottenWithItsKey() {
        remember(card, "111111")
        remember(other, "222222")
        vault.using(card)
        vault.settle(card, PinUse.REFUSED)
        assertFalse(vault.has(card))
        assertNull(vault.opener(card))
        assertNull(keys.keys[card])
        assertEquals("222222", open(other))
    }

    @Test
    fun anotherTypedPinDoesNotReplaceTheStoredOneUntilItWorked() {
        remember(card, "111111")
        vault.seal(card, PinUnlock.pad("999999".toCharArray()), "")
        assertEquals("111111", open(card))
        remember(card, "333333")
        assertEquals("333333", open(card))
    }

    @Test
    fun aBlobMovedToAnotherCardIsRefusedAndForgotten() {
        remember(card, "111111")
        keys.keys[other] = keys.keys.getValue(card)
        store.entries[other] = store.entries.getValue(card)
        assertThrows(PinUnusableException::class.java) { vault.open(other, vault.opener(other)!!) }
        assertFalse(vault.has(other))
    }

    @Test
    fun aDamagedBlobIsForgotten() {
        remember(card, "111111")
        store.entries[card] = StoredPin(ByteArray(256) { 1 }, "")
        assertThrows(PinUnusableException::class.java) { vault.open(card, vault.opener(card)!!) }
        assertFalse(vault.has(card))
    }

    @Test
    fun aKeyLostToANewFingerprintForgetsThePin() {
        remember(card, "111111")
        keys.dead.add(card)
        assertNull(vault.opener(card))
        assertFalse(vault.has(card))
        remember(card, "444444")
        assertEquals("444444", open(card))
    }

    @Test
    fun aPinInUseIsNotOfferedButKept() {
        remember(card, "111111")
        assertTrue(vault.usable(card))
        vault.using(card)
        assertFalse(vault.usable(card))
        assertTrue(vault.has(card))
    }

    @Test
    fun aPinWhoseUseEndedUnknownIsForgotten() {
        remember(card, "111111")
        vault.using(card)
        vault.release(card, PinUse.UNKNOWN)
        assertFalse(vault.usable(card))
        assertFalse(vault.has(card))
    }

    @Test
    fun aPinInUseWhenTheAppDiedIsForgotten() {
        remember(card, "111111")
        vault.using(card)
        val restarted = PinVault(store, keys)
        assertFalse(restarted.usable(card))
        assertFalse(restarted.has(card))
    }

    @Test
    fun aPinThatWasNotRefusedStaysUsable() {
        for (use in listOf(PinUse.ACCEPTED, PinUse.NOT_REFUSED)) {
            remember(card, "111111")
            vault.using(card)
            vault.settle(card, use)
            vault.release(card, PinUse.UNKNOWN)
            assertTrue(vault.usable(card))
            assertEquals("111111", open(card))
        }
    }

    @Test
    fun onlyAPinTheCardCheckedCountsAsAccepted() {
        fun view(state: String, used: Boolean?, after: Int?) =
            PinView("0123456789ab", "", "", "", "", card, "", 3, 0, emptyList(), ByteArray(0), ByteArray(0), state, after, "", pinUsed = used)
        val want = listOf(
            view("unlocked", true, 3) to PinUse.ACCEPTED,
            view("unlocked", false, 3) to PinUse.NOT_REFUSED,
            view("unlocked", null, 3) to PinUse.UNKNOWN,
            view("wrong_pin", true, 2) to PinUse.REFUSED,
            view("wrong_pin", null, null) to PinUse.REFUSED,
            view("failed", false, null) to PinUse.NOT_REFUSED,
            view("failed", true, 3) to PinUse.NOT_REFUSED,
            view("failed", true, 2) to PinUse.UNKNOWN,
            view("failed", true, null) to PinUse.UNKNOWN,
            view("closed", null, null) to PinUse.UNKNOWN,
        )
        for ((v, use) in want) assertEquals("${v.state} ${v.pinUsed} ${v.triesAfter}", use, PinUse.of(v, 3))
    }

    @Test
    fun forgetsEverything() {
        remember(card, "111111")
        remember(other, "222222")
        vault.forgetAll()
        assertTrue(vault.all().isEmpty())
        assertTrue(keys.keys.isEmpty())
    }

    @Test
    fun aPinSealedBeforeForgettingIsNotKept() {
        for (forget in listOf({ vault.forget(card) }, { vault.forgetAll() })) {
            remember(card, "111111")
            val c = vault.seal(card, PinUnlock.pad("222222".toCharArray()), "")
            forget()
            assertFalse(vault.keep(card, c))
            assertFalse(vault.has(card))
        }
    }

    @Test
    fun aPinForgottenWhileInUseStaysForgotten() {
        remember(card, "111111")
        vault.using(card)
        vault.forget(card)
        vault.settle(card, PinUse.ACCEPTED)
        assertFalse(vault.has(card))
        assertFalse(vault.usable(card))
    }

    @Test
    fun serialsOfBothPathsAreTheSame() {
        assertEquals("01234567", CardSerial.of(1234567))
        assertEquals("12345678", CardSerial.of(12345678))
        assertNull(CardSerial.of(-1))
        assertEquals("01234567", CardSerial.of("01234567"))
        assertNull(CardSerial.of("D2760001240103040006123456780000"))
        assertNull(CardSerial.of("../../x1"))
    }

    @Test
    fun unpadReversesPad() {
        for (pin in listOf("1", "123456", "pä\$wörd€𝄞", "x".repeat(127))) {
            assertArrayEquals(pin.toCharArray(), PinUnlock.unpad(PinUnlock.pad(pin.toCharArray())))
        }
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.unpad(ByteArray(5)) }
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.unpad(ByteArray(PinUnlock.PAD_LEN)) }
    }
}
