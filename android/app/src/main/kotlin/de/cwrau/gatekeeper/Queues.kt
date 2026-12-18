package de.cwrau.gatekeeper

import android.content.Context
import android.util.Log
import de.cwrau.gatekeeper.api.PinUnlock

object Queues {
    fun checkAndNotify(ctx: Context) {
        Thread({
            try {
                val prefs = Prefs(ctx)
                val q = prefs.client()?.queue() ?: return@Thread
                val pins = q.pinUnlocks.filter { it.state == PinUnlock.STATE_WAITING }
                val fresh = prefs.markNotified(q.items.map { it.id } + q.signing.map { it.id } + q.approvals.map { it.id } + pins.map { it.id })
                for (it in pins) if (it.id in fresh) Notifications.pinUnlock(ctx, it)
                for (it in q.approvals) if (it.id in fresh) Notifications.approval(ctx, it)
                for (it in q.items) if (it.id in fresh) Notifications.login(ctx, it)
                for (it in q.signing) if (it.id in fresh) Notifications.signing(ctx, it)
            } catch (e: Exception) {
                Log.w("gatekeeper", "queue check failed: ${e.message}")
            }
        }, "gk-queue-check").start()
    }
}
