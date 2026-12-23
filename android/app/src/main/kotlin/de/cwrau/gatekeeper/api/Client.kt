package de.cwrau.gatekeeper.api

import com.google.crypto.tink.subtle.Ed25519Verify
import de.cwrau.gatekeeper.sign.SignView
import de.cwrau.gatekeeper.sign.SigningItem
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URISyntaxException
import java.net.URL
import java.security.SecureRandom
import java.util.Base64

interface RequestSigner {
    val publicKeyDer: ByteArray
    fun sign(message: ByteArray): ByteArray
}

data class HttpResult(val status: Int, val headers: Map<String, String>, val body: ByteArray)

fun interface Transport {
    fun execute(method: String, url: String, headers: Map<String, String>, body: ByteArray?): HttpResult
}

class ApiException(val status: Int, message: String) : Exception(message)

class ForgedResponseException(message: String) : SecurityException(message)

data class QueueItem(
    val id: String,
    val kind: String,
    val tool: String,
    val originHost: String,
    val loginUrl: String,
    val relay: Boolean,
    val callbackPort: Int,
    val callbackPath: String,
    val state: String,
    val expiresAt: String,
)

data class Queue(
    val version: String,
    val items: List<QueueItem>,
    val signing: List<SigningItem> = emptyList(),
    val approvals: List<ApprovalItem> = emptyList(),
    val actions: List<ActionItem> = emptyList(),
    val pinUnlocks: List<PinItem> = emptyList(),
    val pinKey: ByteArray? = null,
) {
    val shownActions: List<ActionItem>
        get() = actions.filterNot { a -> a.kind == "phone_sign" || a.kind == "pin_unlock" || items.any { it.id == a.id } }

    val nothingWaiting: Boolean
        get() = items.isEmpty() && signing.isEmpty() && approvals.isEmpty() && shownActions.isEmpty() && pinUnlocks.none { it.state == PinUnlock.STATE_WAITING }
}

data class PushKeys(val endpoint: String, val p256dh: String, val auth: String)

data class EnrollPayload(val v: Int, val origin: String, val name: String, val token: String, val serverKeySha256: String) {
    val serverKeyShort: String get() = serverKeySha256.take(8) + "…" + serverKeySha256.takeLast(6)

    companion object {
        const val TYPED_PREFIX = "gk1:"
        const val MAX_INPUT = 2048

        fun parse(input: String): EnrollPayload {
            val trimmed = input.trim()
            require(trimmed.length <= MAX_INPUT) { "code too long" }
            val p: EnrollPayload
            val u: URI
            try {
                val text = if (trimmed.startsWith(TYPED_PREFIX)) {
                    val raw = Base64.getUrlDecoder().decode(trimmed.removePrefix(TYPED_PREFIX).trimEnd('='))
                    String(raw, Charsets.UTF_8)
                } else {
                    trimmed
                }
                val o = JSONObject(text)
                p = EnrollPayload(o.getInt("v"), o.getString("origin"), o.getString("name"), o.getString("token"), o.getString("server_key_sha256"))
                u = URI(p.origin)
            } catch (_: JSONException) {
                throw IllegalArgumentException("malformed code")
            } catch (_: URISyntaxException) {
                throw IllegalArgumentException("malformed origin")
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("malformed code")
            }
            require(p.v == 1) { "unknown enrollment format" }
            require(u.scheme == "https" && !u.host.isNullOrEmpty() && (u.path.isNullOrEmpty() || u.path == "/") && u.rawQuery == null) { "origin must be an https origin" }
            require(Protocol.validName(p.name)) { "invalid device name" }
            require(Regex("^[0-9a-f]{64}$").matches(p.token)) { "invalid token" }
            require(Regex("^[0-9a-f]{64}$").matches(p.serverKeySha256)) { "invalid server key fingerprint" }
            return p
        }
    }
}

class HttpTransport : Transport {
    @Volatile private var cancelled = false
    @Volatile private var current: HttpURLConnection? = null

    fun cancel() {
        cancelled = true
        current?.disconnect()
    }

    override fun execute(method: String, url: String, headers: Map<String, String>, body: ByteArray?): HttpResult {
        if (cancelled) throw java.io.InterruptedIOException("cancelled")
        val c = URL(url).openConnection() as HttpURLConnection
        current = c
        if (cancelled) {
            c.disconnect()
            throw java.io.InterruptedIOException("cancelled")
        }
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 15_000
            c.readTimeout = 75_000
            c.requestMethod = method
            c.useCaches = false
            for ((k, v) in headers) c.setRequestProperty(k, v)
            if (body != null) {
                c.doOutput = true
                c.setFixedLengthStreamingMode(body.size)
                c.outputStream.use { it.write(body) }
            }
            val status = c.responseCode
            val stream = if (status >= 400) c.errorStream else c.inputStream
            val out = ByteArrayOutputStream()
            stream?.use { s ->
                val buf = ByteArray(8192)
                while (true) {
                    val n = s.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    if (out.size() > MAX_BODY) throw ApiException(status, "response too large")
                }
            }
            val h = HashMap<String, String>()
            for ((k, v) in c.headerFields) if (k != null && v.isNotEmpty()) h[k.lowercase()] = v[0]
            return HttpResult(status, h, out.toByteArray())
        } finally {
            current = null
            c.disconnect()
        }
    }

    companion object {
        private const val MAX_BODY = 4 shl 20
    }
}

class Client(
    private val origin: String,
    private val device: String,
    private val signer: RequestSigner,
    private val serverKey: ByteArray?,
    private val transport: Transport = HttpTransport(),
    private val connect: String? = null,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    private val random = SecureRandom()

    private fun nonce(): String {
        val b = ByteArray(16)
        random.nextBytes(b)
        return Protocol.hex(b)
    }

    private fun baseHeaders(): MutableMap<String, String> {
        val h = HashMap<String, String>()
        if (connect != null) h["Host"] = URI(origin).rawAuthority
        h["Accept"] = "application/json"
        return h
    }

    private fun url(pathAndQuery: String): String = (connect ?: origin).trimEnd('/') + pathAndQuery

    fun fetchServerKey(expectedSha256: String): ByteArray {
        val nonce = nonce()
        val r = transport.execute("GET", url("/device/v1/server-key?nonce=$nonce"), baseHeaders(), null)
        if (r.status != 200) throw ApiException(r.status, errorText(r))
        val key = Base64.getDecoder().decode(JSONObject(String(r.body, Charsets.UTF_8)).getString("server_key"))
        if (key.size != 32 || Protocol.sha256Hex(key) != expectedSha256) {
            throw ForgedResponseException("the server key does not match the scanned fingerprint")
        }
        val sig = r.headers[Protocol.HEADER_RESP_SIG.lowercase()] ?: throw ForgedResponseException("unsigned server key")
        verifyEd25519(key, Base64.getDecoder().decode(sig), Protocol.serverKeyMessage(nonce, Protocol.sha256Hex(r.body)))
        return key
    }

    private fun verifyEd25519(key: ByteArray, sig: ByteArray, msg: ByteArray) {
        try {
            Ed25519Verify(key).verify(sig, msg)
        } catch (e: java.security.GeneralSecurityException) {
            throw ForgedResponseException("bad server signature")
        } catch (e: IllegalArgumentException) {
            throw ForgedResponseException("bad server signature")
        }
    }

    private fun signedCall(method: String, pathAndQuery: String, body: JSONObject?, key: ByteArray, by: RequestSigner = signer): JSONObject {
        val raw = body?.toString()?.toByteArray(Charsets.UTF_8)
        val bodyHash = Protocol.sha256Hex(raw ?: ByteArray(0))
        val time = now().toString()
        val nonce = nonce()
        val headers = baseHeaders()
        val sig = by.sign(Protocol.requestMessage(device, method, pathAndQuery, time, nonce, bodyHash))
        headers[Protocol.HEADER_DEVICE] = device
        headers[Protocol.HEADER_TIME] = time
        headers[Protocol.HEADER_NONCE] = nonce
        headers[Protocol.HEADER_BODY_SHA256] = bodyHash
        headers[Protocol.HEADER_SIGNATURE] = Base64.getEncoder().encodeToString(sig)
        if (raw != null) headers["Content-Type"] = "application/json"
        val r = transport.execute(method, url(pathAndQuery), headers, raw)
        val respSig = r.headers[Protocol.HEADER_RESP_SIG.lowercase()]
        if (respSig == null) {
            if (r.status == 200) throw ForgedResponseException("unsigned answer")
            throw ApiException(r.status, errorText(r))
        }
        val msg = Protocol.responseMessage(device, nonce, method, pathAndQuery, r.status, Protocol.sha256Hex(r.body))
        verifyEd25519(key, Base64.getDecoder().decode(respSig), msg)
        val json = JSONObject(String(r.body, Charsets.UTF_8))
        if (r.status != 200) throw ApiException(r.status, json.optString("error", "HTTP ${r.status}"))
        return json
    }

    private fun errorText(r: HttpResult): String = try {
        JSONObject(String(r.body, Charsets.UTF_8)).optString("error", "HTTP ${r.status}")
    } catch (e: org.json.JSONException) {
        "HTTP ${r.status}"
    }

    private fun requireKey(): ByteArray = serverKey ?: throw IllegalStateException("not enrolled")

    fun enroll(token: String, key: ByteArray, push: PushKeys?, confirmKeyDer: ByteArray? = null): String {
        val body = JSONObject()
            .put("name", device)
            .put("token", token)
            .put("public_key", Base64.getEncoder().encodeToString(signer.publicKeyDer))
        if (confirmKeyDer != null) body.put("confirm_key", Base64.getEncoder().encodeToString(confirmKeyDer))
        if (push != null) body.put("push", pushJson(push))
        val out = signedCall("POST", "/device/v1/enroll", body, key)
        if (out.getString("device") != device) throw ForgedResponseException("enrolled under another name")
        return out.getString("server_key")
    }

    private fun pushJson(p: PushKeys) = JSONObject().put("endpoint", p.endpoint).put("p256dh", p.p256dh).put("auth", p.auth)

    fun queue(wait: Int = 0, seen: String? = null): Queue {
        val q = if (wait > 0 && seen != null) "?wait=$wait&seen=$seen" else ""
        return parseQueue(signedCall("GET", "/device/v1/queue$q", null, requireKey()))
    }

    fun relay(id: String, callbackUrl: String): Int {
        require(Regex("^[0-9a-f]{12}$").matches(id)) { "invalid id" }
        return signedCall("POST", "/device/v1/relay/$id", JSONObject().put("callback_url", callbackUrl), requireKey()).getInt("status")
    }

    fun loginOpened(id: String) {
        require(Regex("^[0-9a-f]{12}$").matches(id)) { "invalid id" }
        signedCall("POST", "/device/v1/login/$id/opened", JSONObject(), requireKey())
    }

    fun updatePush(p: PushKeys) {
        signedCall("POST", "/device/v1/push", pushJson(p), requireKey())
    }

    private fun requireSignId(id: String) = require(Regex("^[0-9a-f]{12}$").matches(id)) { "invalid id" }

    fun signRequest(id: String): SignView {
        requireSignId(id)
        val v = SignView.parse(signedCall("GET", "/device/v1/sign/$id", null, requireKey()))
        if (v.id != id) throw ForgedResponseException("answer for another signing request")
        return v
    }

    fun answerSign(id: String, index: Int, fingerprint: String, signature: ByteArray, counter: Int, by: RequestSigner = signer) {
        requireSignId(id)
        val body = JSONObject()
            .put("index", index)
            .put("key", fingerprint)
            .put("signature", Base64.getEncoder().encodeToString(signature))
            .put("card_counter", counter)
        signedCall("POST", "/device/v1/sign/$id", body, requireKey(), by)
    }

    fun refuseSign(id: String, reason: String) {
        requireSignId(id)
        signedCall("POST", "/device/v1/sign/$id/refuse", JSONObject().put("reason", reason.take(200)), requireKey())
    }

    fun pinRequest(id: String): PinView {
        require(PinUnlock.ID.matches(id)) { "invalid id" }
        val v = PinView.parse(signedCall("GET", "/device/v1/pin/$id", null, requireKey()))
        if (v.id != id) throw ForgedResponseException("answer for another PIN request")
        return v
    }

    fun answerPin(id: String, sealed: Sealed, by: RequestSigner, verify: Boolean) {
        require(PinUnlock.ID.matches(id)) { "invalid id" }
        val body = JSONObject()
            .put("enc", Base64.getEncoder().encodeToString(sealed.enc))
            .put("ciphertext", Base64.getEncoder().encodeToString(sealed.ciphertext))
        if (verify) body.put("verify", true)
        signedCall("POST", "/device/v1/pin/$id", body, requireKey(), by)
    }

    fun refusePin(id: String, reason: String) {
        require(PinUnlock.ID.matches(id)) { "invalid id" }
        signedCall("POST", "/device/v1/pin/$id/refuse", JSONObject().put("reason", reason.take(200)), requireKey())
    }

    private fun rememberJson(item: ApprovalItem, choice: Choice): JSONObject {
        val offer = requireNotNull(item.remember) { "nothing to remember" }
        return JSONObject().put("offer", offer.hash).put("choice", choice.toJson())
    }

    fun preview(item: ApprovalItem, choice: Choice): Preview {
        require(Approvals.ID.matches(item.id)) { "invalid id" }
        val o = signedCall("POST", "/device/v1/approvals/${item.id}/preview", rememberJson(item, choice), requireKey())
        return Preview(o.getString("text"), o.optBoolean("broad"))
    }

    fun rules(): List<RuleItem> = Remember.parseRules(signedCall("GET", "/device/v1/rules", null, requireKey()))

    fun deleteRule(id: String, by: RequestSigner) {
        require(Approvals.ID.matches(id)) { "invalid id" }
        signedCall("POST", "/device/v1/rules/$id/delete", JSONObject(), requireKey(), by)
    }

    fun decide(item: ApprovalItem, approve: Boolean, reason: String, by: RequestSigner, remember: Choice? = null): String {
        require(Approvals.ID.matches(item.id)) { "invalid id" }
        require(approve || reason.length <= 200) { "reason too long" }
        require(remember == null || remember.approve == approve) { "the rule does not match the decision" }
        val body = JSONObject().put("hash", item.hash)
        if (!approve && remember == null && reason.isNotBlank()) body.put("reason", reason)
        if (remember != null) body.put("remember", rememberJson(item, remember))
        return signedCall("POST", "/device/v1/approvals/${item.id}/${if (approve) "approve" else "deny"}", body, requireKey(), by).getString("status")
    }

    fun logins(): List<LoginItem> = Logins.parse(signedCall("GET", "/device/v1/oauth", null, requireKey()))

    fun loginAgain(id: String, by: RequestSigner): String {
        require(Logins.ID.matches(id)) { "invalid id" }
        val action = signedCall("POST", "/device/v1/oauth/$id/login", JSONObject(), requireKey(), by).getString("action_id")
        require(Approvals.ID.matches(action)) { "invalid action" }
        return action
    }

    companion object {
        fun parseQueue(o: JSONObject): Queue {
            val arr: JSONArray = o.getJSONArray("browser_logins")
            val items = ArrayList<QueueItem>(arr.length())
            for (i in 0 until arr.length()) {
                val it = arr.getJSONObject(i)
                items.add(
                    QueueItem(
                        id = it.getString("id"),
                        kind = it.getString("kind"),
                        tool = it.getString("tool"),
                        originHost = it.getString("origin_host"),
                        loginUrl = it.getString("login_url"),
                        relay = it.getBoolean("relay"),
                        callbackPort = it.optInt("callback_port", 0),
                        callbackPath = it.optString("callback_path", ""),
                        state = it.optString("state", ""),
                        expiresAt = it.getString("expires_at"),
                    ),
                )
            }
            return Queue(
                o.getString("version"),
                items,
                SignView.parseItems(o.optJSONArray("signing")),
                Approvals.parse(o.optJSONArray("approvals")),
                Approvals.parseActions(o.optJSONArray("actions")),
                PinUnlock.parseItems(o.optJSONArray("pin_unlocks")),
                PinUnlock.parseKey(o.optString("pin_key", "")),
            )
        }
    }
}
