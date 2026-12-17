package de.cwrau.gatekeeper

import android.util.Log
import de.cwrau.gatekeeper.api.PushKeys
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

class GatekeeperPushService : PushService() {
    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        val keys = endpoint.pubKeySet ?: run {
            Log.w(TAG, "push endpoint without Web Push keys, ignored")
            return
        }
        val p = PushKeys(endpoint.url, keys.pubKey, keys.auth)
        val prefs = Prefs(this)
        prefs.push = p
        if (!prefs.enrolled) return
        Thread({
            try {
                prefs.client()?.updatePush(p)
            } catch (e: Exception) {
                Log.w(TAG, "push endpoint update failed: ${e.message}")
            }
        }, "gk-push-update").start()
    }

    override fun onMessage(message: PushMessage, instance: String) {
        if (!message.decrypted) return
        Queues.checkAndNotify(applicationContext)
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        Log.w(TAG, "push registration failed: $reason")
    }

    override fun onUnregistered(instance: String) {
        Prefs(this).push = null
    }

    companion object {
        private const val TAG = "gatekeeper"
    }
}
