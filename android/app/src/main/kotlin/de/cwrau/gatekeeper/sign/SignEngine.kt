package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.RequestSigner

interface Card {
    fun signingPublicKey(): ByteArray?
    fun pinTriesLeft(): Int
    fun verifyPin(pin: CharArray)
    fun sign(digest: ByteArray): ByteArray
    fun signatureCounter(): Int
}

interface SignApi {
    fun answer(id: String, index: Int, fingerprint: String, signature: ByteArray, counter: Int, by: RequestSigner?)

    fun next(id: String, after: Int): SignView?
}

class CardRefusedException(message: String) : IllegalStateException(message)

object Pin {
    const val MIN_TRIES = 2

    fun chars(text: CharSequence): CharArray = CharArray(text.length) { text[it] }
}

class SignEngine(private val api: SignApi, private val first: SignView) {
    data class Progress(val signed: Int, val total: Int, val lastIndex: Int, val counter: Int)

    private val total = first.entries.size
    private val sha256 = first.entries.firstOrNull()?.tree?.length == 64

    init {
        require(!first.accepted) { "this request was already accepted on ${first.device.ifEmpty { "another device" }}" }
        require(total > 0) { "the request lists no commits" }
        require(total == 1 || first.entries.none { it.isTag }) { "a tag cannot be part of a list" }
    }

    fun cardKey(card: Card): CardKey {
        val pub = card.signingPublicKey() ?: throw CardRefusedException("the card has no ed25519 signing key")
        val key = first.key(pub) ?: throw CardRefusedException("this card's signing key is not one gatekeeper accepts for this request")
        val tries = card.pinTriesLeft()
        if (tries < Pin.MIN_TRIES) throw CardRefusedException("the card has only $tries PIN tries left; unblock it at the laptop")
        return key
    }

    fun run(card: Card, pin: CharArray, confirm: RequestSigner, pinAccepted: () -> Unit = {}, progress: (Progress) -> Unit = {}): Progress {
        val key = cardKey(card)
        try {
            card.verifyPin(pin)
        } finally {
            pin.fill('\u0000')
        }
        pinAccepted()
        val batch = Batch(first.start, first.entries)
        val fpr = key.fingerprintBytes
        val hashed = PgpSig.hashed(fpr, first.signedAt)
        var view: SignView? = first
        var expected = first.start
        var signed = 0
        var last = Progress(0, total, -1, card.signatureCounter())
        while (view != null) {
            if (view.id != first.id || view.signedAt != first.signedAt) throw BadCommitException("the request changed while signing")
            val cur = view.current
            if (cur != null && cur.index == expected) {
                val entry = first.entries.getOrNull(cur.index - first.start)
                val tag = entry?.isTag == true
                if (tag) TagObject.parse(cur.payload).requireMatches(entry!!) else batch.check(cur.index, CommitObject.parse(cur.payload))
                val sig = card.sign(PgpSig.digest(cur.payload, hashed))
                val armor = PgpSig.assemble(fpr, key.publicKey, hashed, cur.payload, sig)
                val counter = card.signatureCounter()
                api.answer(first.id, cur.index, key.fingerprint, sig, counter, if (signed == 0) confirm else null)
                if (!tag) batch.done(cur.index, cur.payload, armor, sha256)
                signed++
                expected++
                last = Progress(signed, total, cur.index, counter)
                progress(last)
                if (expected - first.start >= total) return last
            } else if (cur != null && cur.index > expected) {
                throw BadCommitException("commit ${cur.index + 1} came before commit ${expected + 1}")
            }
            view = api.next(first.id, expected - 1)
        }
        return last
    }
}
