package de.cwrau.gatekeeper.sign

import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.api.RequestSigner

class ClientSignApi(private val client: Client, private val live: () -> Boolean = { true }) : SignApi {
    override fun answer(id: String, index: Int, fingerprint: String, signature: ByteArray, counter: Int, by: RequestSigner?) {
        if (by != null) {
            client.answerSign(id, index, fingerprint, signature, counter, by)
        } else {
            client.answerSign(id, index, fingerprint, signature, counter)
        }
    }

    override fun next(id: String, after: Int): SignView? {
        var seen = client.queue().version
        while (live()) {
            val v = try {
                client.signRequest(id)
            } catch (e: ApiException) {
                if (e.status == 404) return null
                throw e
            }
            val cur = v.current
            if (cur != null && cur.index > after) return v
            seen = client.queue(WAIT_SECONDS, seen).version
        }
        return null
    }

    companion object {
        const val WAIT_SECONDS = 30
    }
}
