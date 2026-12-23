package de.cwrau.gatekeeper

import android.content.Context
import android.content.SharedPreferences
import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.api.HttpTransport
import de.cwrau.gatekeeper.api.PushKeys
import java.util.Base64

class Prefs(private val context: Context) {
    private val p: SharedPreferences = context.getSharedPreferences("gatekeeper", Context.MODE_PRIVATE)

    val enrolled: Boolean get() = p.getString(SERVER_KEY, null) != null && KeystoreSigner.load() != null
    val origin: String? get() = p.getString(ORIGIN, null)
    val name: String? get() = p.getString(NAME, null)
    var connect: String?
        get() = if (BuildConfig.ALLOW_CONNECT_OVERRIDE) p.getString(CONNECT, null) else null
        set(v) {
            p.edit().putString(CONNECT, v).apply()
        }

    fun saveEnrollment(origin: String, name: String, serverKey: ByteArray) {
        p.edit()
            .putString(ORIGIN, origin)
            .putString(NAME, name)
            .putString(SERVER_KEY, Base64.getEncoder().encodeToString(serverKey))
            .apply()
    }

    fun forget() {
        p.edit().remove(ORIGIN).remove(NAME).remove(SERVER_KEY).remove(NOTIFIED).apply()
        KeystoreSigner.delete()
        ConfirmKey.delete()
        SavedPins.vault(context).forgetAll()
    }

    fun client(transport: HttpTransport = HttpTransport()): Client? {
        val o = origin ?: return null
        val n = name ?: return null
        val k = p.getString(SERVER_KEY, null) ?: return null
        val signer = KeystoreSigner.load() ?: return null
        return Client(o, n, signer, Base64.getDecoder().decode(k), transport, connect)
    }

    var push: PushKeys?
        get() {
            val e = p.getString(PUSH_ENDPOINT, null) ?: return null
            return PushKeys(e, p.getString(PUSH_P256DH, "") ?: "", p.getString(PUSH_AUTH, "") ?: "")
        }
        set(v) {
            val ed = p.edit()
            if (v == null) {
                ed.remove(PUSH_ENDPOINT).remove(PUSH_P256DH).remove(PUSH_AUTH)
            } else {
                ed.putString(PUSH_ENDPOINT, v.endpoint).putString(PUSH_P256DH, v.p256dh).putString(PUSH_AUTH, v.auth)
            }
            ed.apply()
        }

    @Synchronized
    fun markNotified(ids: Collection<String>): Set<String> {
        val old = p.getStringSet(NOTIFIED, emptySet()) ?: emptySet()
        val fresh = ids.filter { it !in old }.toSet()
        p.edit().putStringSet(NOTIFIED, ids.toSet()).apply()
        return fresh
    }

    companion object {
        private const val ORIGIN = "origin"
        private const val NAME = "name"
        private const val SERVER_KEY = "server_key"
        private const val CONNECT = "connect"
        private const val PUSH_ENDPOINT = "push_endpoint"
        private const val PUSH_P256DH = "push_p256dh"
        private const val PUSH_AUTH = "push_auth"
        private const val NOTIFIED = "notified"
    }
}
