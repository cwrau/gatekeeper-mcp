package de.cwrau.gatekeeper.sign

import com.google.crypto.tink.subtle.Ed25519Verify
import java.io.ByteArrayOutputStream
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.Base64

class BadSignatureException(message: String) : SecurityException(message)

object PgpSig {
    const val FINGERPRINT_LEN = 20
    const val SIGNATURE_LEN = 64
    private const val ALGO_EDDSA = 22
    private const val HASH_SHA512 = 10
    private const val TAG_SIGNATURE = 2
    private const val SUB_CREATED = 2
    private const val SUB_ISSUER = 16
    private const val SUB_ISSUER_FPR = 33
    private const val HASHED_LEN = 4 + 2 + (2 + 1 + FINGERPRINT_LEN) + (2 + 4)

    fun hashed(fpr: ByteArray, created: Long): ByteArray {
        require(fpr.size == FINGERPRINT_LEN) { "the fingerprint must have 20 bytes" }
        require(created in 1..0xFFFFFFFFL) { "the creation time is out of range" }
        val out = ByteArrayOutputStream(HASHED_LEN)
        out.write(byteArrayOf(4, 0, ALGO_EDDSA.toByte(), HASH_SHA512.toByte()))
        out.write(u16(HASHED_LEN - 6))
        out.write(byteArrayOf((2 + FINGERPRINT_LEN).toByte(), SUB_ISSUER_FPR.toByte(), 4))
        out.write(fpr)
        out.write(byteArrayOf(5, SUB_CREATED.toByte()))
        out.write(u32(created))
        return out.toByteArray()
    }

    fun digest(payload: ByteArray, hashed: ByteArray): ByteArray {
        val d = MessageDigest.getInstance("SHA-512")
        d.update(payload)
        d.update(hashed)
        d.update(byteArrayOf(4, 0xFF.toByte()))
        d.update(u32(hashed.size.toLong()))
        return d.digest()
    }

    fun verify(publicKey: ByteArray, digest: ByteArray, sig: ByteArray) {
        if (publicKey.size != 32 || sig.size != SIGNATURE_LEN) throw BadSignatureException("the card's signature has the wrong size")
        try {
            Ed25519Verify(publicKey).verify(sig, digest)
        } catch (_: GeneralSecurityException) {
            throw BadSignatureException("the card's signature does not verify")
        }
    }

    fun assemble(fpr: ByteArray, publicKey: ByteArray, hashed: ByteArray, payload: ByteArray, sig: ByteArray): String {
        val d = digest(payload, hashed)
        verify(publicKey, d, sig)
        val body = ByteArrayOutputStream()
        body.write(hashed)
        body.write(byteArrayOf(0, 10, 9, SUB_ISSUER.toByte()))
        body.write(fpr, FINGERPRINT_LEN - 8, 8)
        body.write(d, 0, 2)
        body.write(mpi(sig.copyOfRange(0, 32)))
        body.write(mpi(sig.copyOfRange(32, 64)))
        val b = body.toByteArray()
        if (b.size >= 192) throw BadSignatureException("signature packet too long")
        val pkt = byteArrayOf((0xC0 or TAG_SIGNATURE).toByte(), b.size.toByte()) + b
        return armor(pkt)
    }

    fun signedCommit(payload: ByteArray, armor: String): ByteArray {
        val i = indexOf(payload, byteArrayOf('\n'.code.toByte(), '\n'.code.toByte()))
        require(i >= 0) { "the commit has no message separator" }
        val out = ByteArrayOutputStream()
        out.write(payload, 0, i + 1)
        out.write("gpgsig ".toByteArray(Charsets.US_ASCII))
        out.write(armor.removeSuffix("\n").replace("\n", "\n ").toByteArray(Charsets.US_ASCII))
        out.write('\n'.code)
        out.write(payload, i + 1, payload.size - i - 1)
        return out.toByteArray()
    }

    fun commitId(obj: ByteArray, sha256: Boolean): String {
        val d = MessageDigest.getInstance(if (sha256) "SHA-256" else "SHA-1")
        d.update("commit ${obj.size}\u0000".toByteArray(Charsets.US_ASCII))
        d.update(obj)
        return hex(d.digest())
    }

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "not hex" }
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    private fun indexOf(b: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..b.size - needle.size) {
            for (j in needle.indices) if (b[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun u16(v: Int) = byteArrayOf((v shr 8).toByte(), v.toByte())

    private fun u32(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())

    private fun mpi(raw: ByteArray): ByteArray {
        var start = 0
        while (start < raw.size && raw[start].toInt() == 0) start++
        val b = raw.copyOfRange(start, raw.size)
        val bits = if (b.isEmpty()) 0 else 8 * b.size - Integer.numberOfLeadingZeros(b[0].toInt() and 0xff) + 24
        return u16(bits) + b
    }

    private fun crc24(b: ByteArray): Int {
        var crc = 0xB704CE
        for (c in b) {
            crc = crc xor ((c.toInt() and 0xff) shl 16)
            repeat(8) {
                crc = crc shl 1
                if (crc and 0x1000000 != 0) crc = crc xor 0x1864CFB
            }
        }
        return crc and 0xFFFFFF
    }

    private fun armor(pkt: ByteArray): String {
        var enc = Base64.getEncoder().encodeToString(pkt)
        val s = StringBuilder("-----BEGIN PGP SIGNATURE-----\n\n")
        while (enc.length > 64) {
            s.append(enc, 0, 64).append('\n')
            enc = enc.substring(64)
        }
        s.append(enc).append('\n')
        val c = crc24(pkt)
        s.append('=').append(Base64.getEncoder().encodeToString(byteArrayOf((c shr 16).toByte(), (c shr 8).toByte(), c.toByte()))).append('\n')
        s.append("-----END PGP SIGNATURE-----\n")
        return s.toString()
    }
}
