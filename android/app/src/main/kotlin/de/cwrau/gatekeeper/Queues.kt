package de.cwrau.gatekeeper

import android.content.Context
import android.util.Log

object Queues {
    fun checkAndNotify(ctx: Context) {
        Thread({
            try {
                val prefs = Prefs(ctx)
                val q = prefs.client()?.queue() ?: return@Thread
                val fresh = prefs.markNotified(q.items.map { it.id } + q.signing.map { it.id } + q.approvals.map { it.id })
                for (it in q.approvals) if (it.id in fresh) Notifications.approval(ctx, it)
                for (it in q.items) if (it.id in fresh) Notifications.login(ctx, it)
                for (it in q.signing) if (it.id in fresh) Notifications.signing(ctx, it)
            } catch (e: Exception) {
                Log.w("gatekeeper", "queue check failed: ${e.message}")
            }
        }, "gk-queue-check").start()
    }
}
