package de.cwrau.gatekeeper.sign

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PgpSigTest {
    companion object {
        const val PAYLOAD = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
            "author W0a Spike <w0a@example.com> 1797465600 +0000\n" +
            "committer W0a Spike <w0a@example.com> 1797465600 +0000\n\n" +
            "w0a: phone-signed test commit\n"
        const val FPR = "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7"
        const val PUB = "b1ae2f3cbcc58f73298745da5b3055af648f569903a1d850484c824b2ba9e682"
        const val DIGEST = "ff7fabed86577fcc1acefee6eb2e5ecc3eb12b5e9fc53fd7e224499bd892b0467c6abc30d5b436bd2ff2402491285e93a1010bd12fce4dc2754f6073ce94ab83"
        const val SIG = "0754dd92e001782d42a24d0583c46793c9c351ce8c97984b240a9221600dd767f98e76716a01488af766b0c5315514cbc7fdc27d8a5726d3ac1ab78f4d01260c"
        const val TIME = 1797545729L
        const val ARMOR = "-----BEGIN PGP SIGNATURE-----\n\n" +
            "wnUEABYKAB0WIQQ2F+V6pLfNNjepPc2A7Jmn+bG79wUCayRfAQAKCRCA7Jmn+bG7\n" +
            "9/9/APsHVN2S4AF4LUKiTQWDxGeTycNRzoyXmEskCpIhYA3XZwEA+Y52cWoBSIr3\n" +
            "ZrDFMVUUy8f9wn2KVybTrBq3j00BJgw=\n" +
            "=/erv\n" +
            "-----END PGP SIGNATURE-----\n"
    }

    @Test
    fun cardSignatureFromThePhoneSpike() {
        val fpr = PgpSig.unhex(FPR)
        val h = PgpSig.hashed(fpr, TIME)
        val d = PgpSig.digest(PAYLOAD.toByteArray(), h)
        assertEquals(DIGEST, PgpSig.hex(d))
        val armor = PgpSig.assemble(fpr, PgpSig.unhex(PUB), h, PAYLOAD.toByteArray(), PgpSig.unhex(SIG))
        assertEquals(ARMOR, armor)
    }

    @Test
    fun signedCommitMatchesTheIdGitComputed() {
        val obj = PgpSig.signedCommit(PAYLOAD.toByteArray(), ARMOR)
        assertEquals("4d9df2446ce202b8091d906aaed6ac0f6d7ed370", PgpSig.commitId(obj, sha256 = false))
        assertThrows(IllegalArgumentException::class.java) { PgpSig.signedCommit("tree x\n".toByteArray(), ARMOR) }
    }

    @Test
    fun tamperedSignaturesAndPayloadsAreRefused() {
        val fpr = PgpSig.unhex(FPR)
        val h = PgpSig.hashed(fpr, TIME)
        val sig = PgpSig.unhex(SIG)
        sig[10] = (sig[10].toInt() xor 1).toByte()
        assertThrows(BadSignatureException::class.java) { PgpSig.assemble(fpr, PgpSig.unhex(PUB), h, PAYLOAD.toByteArray(), sig) }
        assertThrows(BadSignatureException::class.java) {
            PgpSig.assemble(fpr, PgpSig.unhex(PUB), h, (PAYLOAD + "x").toByteArray(), PgpSig.unhex(SIG))
        }
        assertThrows(BadSignatureException::class.java) { PgpSig.assemble(fpr, PgpSig.unhex(PUB), h, PAYLOAD.toByteArray(), ByteArray(63)) }
    }

    @Test
    fun hashedRefusesBadInput() {
        assertThrows(IllegalArgumentException::class.java) { PgpSig.hashed(ByteArray(19), TIME) }
        assertThrows(IllegalArgumentException::class.java) { PgpSig.hashed(ByteArray(20), 0) }
        assertThrows(IllegalArgumentException::class.java) { PgpSig.hashed(ByteArray(20), 0x100000000L) }
    }

    @Test
    fun hexRoundTrip() {
        assertArrayEquals(byteArrayOf(0, 0x7f, -1), PgpSig.unhex("007fFF"))
        assertEquals("007fff", PgpSig.hex(byteArrayOf(0, 0x7f, -1)))
        assertThrows(IllegalArgumentException::class.java) { PgpSig.unhex("0g") }
    }
}
