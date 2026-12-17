package de.cwrau.gatekeeper.api

import java.security.MessageDigest

object Protocol {
    const val HEADER_DEVICE = "X-Gk-Device"
    const val HEADER_TIME = "X-Gk-Time"
    const val HEADER_NONCE = "X-Gk-Nonce"
    const val HEADER_SIGNATURE = "X-Gk-Signature"
    const val HEADER_BODY_SHA256 = "X-Gk-Content-Sha256"
    const val HEADER_RESP_SIG = "X-Gk-Resp-Sig"

    fun requestMessage(device: String, method: String, uri: String, time: String, nonce: String, bodyHash: String): ByteArray =
        "gkd1\n$device\n$method\n$uri\n$time\n$nonce\n$bodyHash".toByteArray(Charsets.UTF_8)

    fun responseMessage(device: String, nonce: String, method: String, uri: String, status: Int, bodyHash: String): ByteArray =
        "gkdr1\n$device\n$nonce\n$method\n$uri\n$status\n$bodyHash".toByteArray(Charsets.UTF_8)

    fun serverKeyMessage(nonce: String, bodyHash: String): ByteArray =
        "gks1\n$nonce\n$bodyHash".toByteArray(Charsets.UTF_8)

    fun sha256Hex(b: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(b))

    fun hex(b: ByteArray): String {
        val out = StringBuilder(b.size * 2)
        for (x in b) {
            out.append("0123456789abcdef"[(x.toInt() shr 4) and 0xf])
            out.append("0123456789abcdef"[x.toInt() and 0xf])
        }
        return out.toString()
    }

    fun validName(s: String): Boolean = Regex("^[a-z0-9][a-z0-9-]{0,31}$").matches(s)
}
