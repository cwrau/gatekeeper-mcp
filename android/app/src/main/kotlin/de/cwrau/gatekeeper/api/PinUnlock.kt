package de.cwrau.gatekeeper.api

import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.util.Bytes
import de.cwrau.gatekeeper.sign.BadCommitException
import de.cwrau.gatekeeper.sign.CommitObject
import de.cwrau.gatekeeper.sign.Entry
import de.cwrau.gatekeeper.sign.SignView
import de.cwrau.gatekeeper.sign.TagObject
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64

data class PinItem(
    val id: String,
    val createdAt: String,
    val expiresAt: String,
    val repo: String,
    val state: String,
    val ssh: Boolean = false,
    val target: String = "",
    val terminal: Boolean = false,
) {
    val label: String get() = when {
        ssh -> target
        terminal -> "$target in $repo"
        else -> repo
    }
}

data class TerminalPrompt(val program: String, val command: String, val directory: String, val caller: String)

data class SshLogin(val user: String, val host: String, val hostKey: String, val key: String, val caller: String)

data class PinView(
    val id: String,
    val expiresAt: String,
    val repo: String,
    val session: String,
    val host: String,
    val serial: String,
    val fingerprint: String,
    val triesLeft: Int,
    val start: Int,
    val entries: List<Entry>,
    val payload: ByteArray,
    val contentSha256: ByteArray,
    val state: String,
    val triesAfter: Int?,
    val device: String,
    val ssh: SshLogin? = null,
    val aoe: AoeSession? = null,
    val cardName: String = "",
    val terminal: TerminalPrompt? = null,
    val pinUsed: Boolean? = null,
    val canVerify: Boolean = false,
    val pinVerified: Boolean = false,
) {
    val canRemember: Boolean get() = terminal == null || canVerify

    val mayKeep: Boolean get() = terminal == null || pinVerified

    fun problem(): String? {
        if (terminal != null) return if (entries.isEmpty() && payload.isEmpty()) null else "a terminal request lists commits"
        if (ssh != null) return if (entries.isEmpty() && payload.isEmpty()) null else "an SSH login request lists commits"
        val e = entries.firstOrNull() ?: return "the request lists no commits"
        if (e.isTag) {
            return try {
                TagObject.parse(payload).requireMatches(e)
                null
            } catch (ex: BadCommitException) {
                ex.message
            }
        }
        val c = try {
            CommitObject.parse(payload)
        } catch (ex: BadCommitException) {
            return ex.message
        }
        if (c.tree != e.tree || c.author != e.author || c.message != e.message) {
            return "the commit gpg signs differs from the listed one in tree, author or message"
        }
        return null
    }

    companion object {
        private val SERIAL = Regex("^[0-9A-Za-z]{1,64}$")
        private val FPR = Regex("^[0-9A-F]{40}$")
        private val SSH_FPR = Regex("^SHA256:[0-9A-Za-z+/]{43}$")

        private fun parseSsh(o: JSONObject): SshLogin? = when (o.optString("kind", PinUnlock.KIND_COMMIT)) {
            PinUnlock.KIND_COMMIT, PinUnlock.KIND_TERMINAL -> null
            PinUnlock.KIND_SSH -> o.getJSONObject("ssh").let {
                SshLogin(it.optString("user", ""), it.optString("host", ""), it.optString("host_key", ""), it.getString("key"), it.getString("caller"))
            }
            else -> throw IllegalArgumentException("unknown kind of PIN request, update the app")
        }

        private fun parseTerminal(o: JSONObject): TerminalPrompt? = if (o.optString("kind") != PinUnlock.KIND_TERMINAL) {
            null
        } else {
            o.getJSONObject("terminal").let {
                TerminalPrompt(it.getString("program"), it.optString("command", ""), it.optString("directory", ""), it.optString("caller", ""))
            }
        }

        fun parse(o: JSONObject): PinView {
            val id = o.getString("id")
            require(PinUnlock.ID.matches(id)) { "invalid request id" }
            val serial = o.getString("serial")
            val fpr = o.getString("fingerprint")
            val ssh = parseSsh(o)
            val terminal = parseTerminal(o)
            val fprOk = when {
                terminal != null -> fpr.isEmpty()
                ssh != null -> SSH_FPR.matches(fpr) && ssh.key == fpr
                else -> FPR.matches(fpr)
            }
            require(SERIAL.matches(serial) && fprOk) { "invalid card" }
            val content = PinUnlock.unhex(o.getString("content_sha256"))
            require(content.size == 32) { "invalid content hash" }
            val es = o.getJSONArray("entries")
            return PinView(
                id = id,
                expiresAt = o.getString("expires_at"),
                repo = o.optString("repo", ""),
                session = o.optString("session", ""),
                host = o.optString("host", ""),
                serial = serial,
                fingerprint = fpr,
                triesLeft = o.getInt("tries_left"),
                start = o.getInt("start"),
                entries = (0 until es.length()).map { SignView.parseEntry(es.getJSONObject(it)) },
                payload = Base64.getDecoder().decode(o.getString("payload")),
                contentSha256 = content,
                state = o.getString("state"),
                triesAfter = if (o.has("tries_after")) o.getInt("tries_after") else null,
                device = o.optString("device", ""),
                ssh = ssh,
                aoe = AoeSession.parse(o),
                cardName = o.optString("card_name", ""),
                terminal = terminal,
                pinUsed = if (o.has("pin_used")) o.getBoolean("pin_used") else null,
                canVerify = o.optBoolean("can_verify", false),
                pinVerified = o.optBoolean("pin_verified", false),
            )
        }
    }
}

class Sealed(val enc: ByteArray, val ciphertext: ByteArray)

object PinUnlock {
    const val INFO = "gatekeeper pin v1"
    const val PAD_LEN = 128
    const val ENC_LEN = 32
    const val KIND_COMMIT = "commit"
    const val KIND_SSH = "ssh"
    const val KIND_TERMINAL = "terminal"
    const val STATE_WAITING = "waiting"
    const val STATE_DELIVERED = "delivered"
    const val STATE_UNLOCKED = "unlocked"
    const val STATE_WRONG_PIN = "wrong_pin"
    val ID = Regex("^[0-9a-f]{12}$")

    private val params: HpkeParameters by lazy {
        HybridConfig.register()
        HpkeParameters.builder()
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.CHACHA20_POLY1305)
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .build()
    }

    val hpkeParameters: HpkeParameters get() = params

    fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' }) { "invalid hex" }
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    fun parseItems(a: JSONArray?): List<PinItem> {
        if (a == null) return emptyList()
        return (0 until a.length()).map {
            val o = a.getJSONObject(it)
            PinItem(
                o.getString("id"), o.getString("created_at"), o.getString("expires_at"), o.optString("repo", ""), o.getString("state"),
                o.optString("kind", KIND_COMMIT) == KIND_SSH, o.optString("target", ""), o.optString("kind") == KIND_TERMINAL,
            )
        }.filter { ID.matches(it.id) }
    }

    fun parseKey(s: String?): ByteArray? {
        if (s.isNullOrEmpty()) return null
        return try {
            Base64.getDecoder().decode(s).takeIf { it.size == 32 }
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    fun utcSeconds(time: String): String {
        val t = OffsetDateTime.parse(time).toInstant()
        require(t.nano == 0) { "the expiry has fractional seconds" }
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochSecond(t.epochSecond))
    }

    fun info(id: String, serial: String, fingerprint: String, content: ByteArray, device: String, expires: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(INFO.toByteArray(Charsets.UTF_8))
        for (f in listOf(id.toByteArray(Charsets.UTF_8), serial.toByteArray(Charsets.UTF_8), fingerprint.toByteArray(Charsets.UTF_8), content, device.toByteArray(Charsets.UTF_8), utcSeconds(expires).toByteArray(Charsets.UTF_8))) {
            require(f.size < 0x10000) { "field too long" }
            out.write(f.size shr 8)
            out.write(f.size and 0xff)
            out.write(f)
        }
        return out.toByteArray()
    }

    fun info(v: PinView, device: String): ByteArray = info(v.id, v.serial, v.fingerprint, v.contentSha256, device, v.expiresAt)

    fun pad(pin: CharArray): ByteArray {
        val enc = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        val buf: ByteBuffer = try {
            enc.encode(CharBuffer.wrap(pin))
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("the PIN is not valid text")
        }
        try {
            val n = buf.remaining()
            require(n in 1 until PAD_LEN) { "the PIN must be 1 to ${PAD_LEN - 1} bytes" }
            val out = ByteArray(PAD_LEN)
            buf.get(out, 0, n)
            for (i in 0 until n) {
                if (out[i] == 0.toByte()) {
                    out.fill(0)
                    throw IllegalArgumentException("the PIN must not contain NUL")
                }
            }
            return out
        } finally {
            if (buf.hasArray()) buf.array().fill(0)
        }
    }

    fun unpad(padded: ByteArray): CharArray {
        val n = padded.indexOf(0)
        require(padded.size == PAD_LEN && n > 0) { "invalid PIN" }
        val buf = Charsets.UTF_8.decode(ByteBuffer.wrap(padded, 0, n))
        val out = CharArray(buf.remaining())
        buf.get(out)
        if (buf.hasArray()) buf.array().fill('\u0000')
        return out
    }

    fun seal(publicKey: ByteArray, padded: ByteArray, info: ByteArray): Sealed {
        require(publicKey.size == 32 && padded.size == PAD_LEN) { "invalid seal input" }
        val pk = HpkePublicKey.create(params, Bytes.copyFrom(publicKey), null)
        val handle = KeysetHandle.newBuilder().addEntry(KeysetHandle.importKey(pk).withRandomId().makePrimary()).build()
        val out = handle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java).encrypt(padded, info)
        require(out.size == ENC_LEN + PAD_LEN + 16) { "unexpected sealed size" }
        return Sealed(out.copyOfRange(0, ENC_LEN), out.copyOfRange(ENC_LEN, out.size))
    }
}
