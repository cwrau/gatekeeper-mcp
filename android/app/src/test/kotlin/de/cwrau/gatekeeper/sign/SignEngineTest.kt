package de.cwrau.gatekeeper.sign

import com.google.crypto.tink.subtle.Ed25519Sign
import com.yubico.yubikit.openpgp.Kdf
import com.yubico.yubikit.openpgp.Pw
import de.cwrau.gatekeeper.api.RequestSigner
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SignEngineTest {
    private val tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    private val base = "1111111111111111111111111111111111111111"
    private val author = "A <a@example.com> 1 +0000"
    private val fpr = "36".repeat(20).uppercase()
    private val signedAt = 1_800_000_000L

    private class FakeCard(val kp: Ed25519Sign.KeyPair, var tries: Int = 3) : Card {
        var pins = ArrayList<String>()
        var signatures = 0
        var publicKey: ByteArray? = kp.publicKey

        override fun signingPublicKey() = publicKey
        override fun pinTriesLeft() = tries
        var wrong = false
        override fun verifyPin(pin: CharArray) {
            pins.add(String(pin))
            if (wrong) throw IllegalStateException("wrong PIN")
        }

        override fun sign(digest: ByteArray): ByteArray {
            signatures++
            return Ed25519Sign(kp.privateKey).sign(digest)
        }

        override fun signatureCounter() = 100 + signatures
    }

    private object Confirm : RequestSigner {
        override val publicKeyDer = ByteArray(0)
        override fun sign(message: ByteArray) = ByteArray(0)
    }

    private fun payload(parent: String, msg: String, author: String = this.author, committer: String = "A <a@example.com> 2 +0000") =
        "tree $tree\nparent $parent\nauthor $author\ncommitter $committer\n\n$msg".toByteArray()

    private inner class Server(val card: FakeCard, val entries: List<Entry>, val payloadFor: (Int, String) -> ByteArray) : SignApi {
        val answers = ArrayList<Pair<Int, RequestSigner?>>()
        val ids = HashMap<Int, String>()
        var stopAfter = Int.MAX_VALUE

        fun view(index: Int): SignView? {
            if (index >= entries.size || index >= stopAfter) return null
            val parent = if (index == 0) base else ids.getValue(index - 1)
            return SignView(
                "0123456789ab", "2026-12-18T00:00:00Z", signedAt, "example/repo", "s1", "host",
                listOf(CardKey(fpr, card.kp.publicKey)), 0, entries, Current(index, payloadFor(index, parent)), index > 0, index, "",
            )
        }

        override fun answer(id: String, index: Int, fingerprint: String, signature: ByteArray, counter: Int, by: RequestSigner?) {
            assertEquals(fpr, fingerprint)
            answers.add(index to by)
            val p = view(index)!!.current!!.payload
            val armor = PgpSig.assemble(PgpSig.unhex(fpr), card.kp.publicKey, PgpSig.hashed(PgpSig.unhex(fpr), signedAt), p, signature)
            ids[index] = PgpSig.commitId(PgpSig.signedCommit(p, armor), false)
        }

        override fun next(id: String, after: Int): SignView? = view(after + 1)
    }

    private fun chain(n: Int): List<Entry> = (0 until n).map { i ->
        Entry(tree, listOf(if (i == 0) Parent(base, null) else Parent(null, i - 1)), author, "commit $i\n", null)
    }

    @Test
    fun signsAChainWithOnePinAndOneConfirmation() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(3)) { i, parent -> payload(parent, "commit $i\n") }
        val pin = "pä$€".toCharArray()
        val p = SignEngine(s, s.view(0)!!).run(card, pin, Confirm)
        assertEquals(3, p.signed)
        assertEquals(listOf("pä$€"), card.pins)
        assertTrue(pin.all { it == '\u0000' })
        assertEquals(listOf(0 to Confirm, 1 to null, 2 to null), s.answers)
    }

    @Test
    fun tellsOnceThatTheCardAcceptedThePin() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(2)) { i, parent -> payload(parent, "commit $i\n") }
        val at = ArrayList<Pair<Int, Int>>()
        SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm, pinAccepted = { at.add(card.pins.size to card.signatures) })
        assertEquals(listOf(1 to 0), at)
    }

    @Test
    fun aRefusedPinIsNotReportedAsAccepted() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair()).apply { wrong = true }
        val s = Server(card, chain(1)) { i, parent -> payload(parent, "commit $i\n") }
        var accepted = false
        val pin = "1".toCharArray()
        assertThrows(IllegalStateException::class.java) { SignEngine(s, s.view(0)!!).run(card, pin, Confirm, pinAccepted = { accepted = true }) }
        assertTrue(!accepted && pin.all { it == '\u0000' })
        assertEquals(0, card.signatures)
    }

    @Test
    fun signsAChainCommittedByAnotherPersonThanTheAuthor() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(2)) { i, parent -> payload(parent, "commit $i\n", committer = "U <u@example.com> ${i + 5} +0100") }
        assertEquals(2, SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm).signed)
    }

    @Test
    fun stopsAtACommitOffTheConfirmedList() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(3)) { i, parent -> payload(parent, if (i == 1) "something else\n" else "commit $i\n") }
        assertThrows(BadCommitException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
        assertEquals(1, card.signatures)
    }

    @Test
    fun stopsWhenTheParentIsNotTheCommitJustSigned() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(2)) { i, parent -> payload(if (i == 1) base else parent, "commit $i\n") }
        assertThrows(BadCommitException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
        assertEquals(1, card.signatures)
    }

    @Test
    fun stopsAtOtherAuthorsOrExtraHeaders() {
        for (bad in listOf<(String) -> ByteArray>(
            { parent -> payload(parent, "commit 1\n", "M <m@example.com> 1 +0000") },
            { parent -> payload(parent, "commit 1\n", committer = "M <m@example.com> 2 +0000") },
            { parent -> payload(parent, "commit 1\n", committer = "A <m@example.com> 2 +0000") },
            { parent -> "tree $tree\nparent $parent\nauthor $author\ncommitter A <a@example.com> 2 +0000\nencoding latin1\n\ncommit 1\n".toByteArray() },
        )) {
            val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
            val s = Server(card, chain(2)) { i, parent -> if (i == 1) bad(parent) else payload(parent, "commit $i\n") }
            assertThrows(BadCommitException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
            assertEquals(1, card.signatures)
        }
    }

    @Test
    fun endsQuietlyWhenGatekeeperClosesTheRequest() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(3)) { i, parent -> payload(parent, "commit $i\n") }
        s.stopAfter = 1
        val p = SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm)
        assertEquals(1, p.signed)
        assertEquals(3, p.total)
    }

    @Test
    fun refusesAnotherCardOrTooFewTriesBeforeThePin() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(1)) { _, parent -> payload(parent, "commit 0\n") }
        val other = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        assertThrows(CardRefusedException::class.java) { SignEngine(s, s.view(0)!!).run(other, "1".toCharArray(), Confirm) }
        other.publicKey = null
        assertThrows(CardRefusedException::class.java) { SignEngine(s, s.view(0)!!).run(other, "1".toCharArray(), Confirm) }
        card.tries = 1
        assertThrows(CardRefusedException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
        assertTrue(card.pins.isEmpty() && other.pins.isEmpty())
        assertEquals(0, card.signatures + other.signatures)
    }

    private fun tagPayload(msg: String = "release\n") = "object $base\ntype commit\ntag v1.0\ntagger $author\n\n$msg".toByteArray()

    private fun tagEntry() = Entry("", emptyList(), author, "release\n", null, kind = "tag", objectId = base, objectType = "commit", tag = "v1.0")

    @Test
    fun signsATagWithOnePinAndOneConfirmation() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, listOf(tagEntry())) { _, _ -> tagPayload() }
        val p = SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm)
        assertEquals(1, p.signed)
        assertEquals(listOf(0 to Confirm), s.answers)
    }

    @Test
    fun stopsAtATagThatIsNotTheListedOne() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, listOf(tagEntry())) { _, _ -> tagPayload("other\n") }
        assertThrows(BadCommitException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
        assertEquals(0, card.signatures)
    }

    @Test
    fun stopsAtACommitWhereATagIsListed() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, listOf(tagEntry())) { _, parent -> payload(parent, "release\n") }
        assertThrows(BadCommitException::class.java) { SignEngine(s, s.view(0)!!).run(card, "1".toCharArray(), Confirm) }
        assertEquals(0, card.signatures)
    }

    @Test
    fun refusesATagInsideAChain() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, listOf(tagEntry(), tagEntry())) { _, _ -> tagPayload() }
        assertThrows(IllegalArgumentException::class.java) { SignEngine(s, s.view(0)!!) }
    }

    @Test
    fun refusesARequestAlreadyAcceptedElsewhere() {
        val card = FakeCard(Ed25519Sign.KeyPair.newKeyPair())
        val s = Server(card, chain(2)) { i, parent -> payload(parent, "commit $i\n") }
        s.answer("0123456789ab", 0, fpr, card.sign(PgpSig.digest(s.view(0)!!.current!!.payload, PgpSig.hashed(PgpSig.unhex(fpr), signedAt))), 1, null)
        assertThrows(IllegalArgumentException::class.java) { SignEngine(s, s.view(1)!!) }
    }

    @Test
    fun pinFieldTextReachesTheCardAsUtf8() {
        val typed: CharSequence = StringBuilder("aB3-ä€𝄞 x")
        val chars = Pin.chars(typed)
        assertArrayEquals("aB3-ä€𝄞 x".toByteArray(Charsets.UTF_8), Kdf.None().process(Pw.USER, chars))
    }
}
