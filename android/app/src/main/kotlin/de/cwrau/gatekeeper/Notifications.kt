package de.cwrau.gatekeeper

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import de.cwrau.gatekeeper.api.ApprovalItem
import de.cwrau.gatekeeper.api.PinItem
import de.cwrau.gatekeeper.api.QueueItem
import de.cwrau.gatekeeper.sign.SigningItem
import de.cwrau.gatekeeper.sign.Visible

object Notifications {
    const val LISTENING_ID = 1
    const val RESULT_ID = 2
    private const val LOGIN_BASE = 1000
    private const val KIND_DEVICE_CODE = "device_code"
    private const val CH_LOGIN = "logins"
    private const val CH_SERVICE = "listener"
    private const val CH_RESULT = "results"
    private const val CH_SIGNING = "signing"
    private const val CH_APPROVALS = "approvals"
    private const val CH_PIN = "pin"

    fun channels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_LOGIN, ctx.getString(R.string.channel_logins), NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_SERVICE, ctx.getString(R.string.channel_listener), NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(CH_RESULT, ctx.getString(R.string.channel_results), NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CH_SIGNING, ctx.getString(R.string.channel_signing), NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_APPROVALS, ctx.getString(R.string.channel_approvals), NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_PIN, ctx.getString(R.string.channel_pin), NotificationManager.IMPORTANCE_HIGH))
    }

    fun pinUnlock(ctx: Context, item: PinItem) {
        val i = Intent(ctx, PinActivity::class.java).putExtra(PinActivity.EXTRA_ID, item.id)
        val pi = PendingIntent.getActivity(ctx, item.id.hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(ctx, CH_PIN)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.pin_notification_title))
            .setContentText(ctx.getString(if (item.ssh) R.string.pin_notification_ssh else R.string.pin_notification_text, Visible.text(item.label, keepNewlines = false)))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setCategory(Notification.CATEGORY_REMINDER)
            .build()
        post(ctx, loginId(item.id), n)
    }

    private fun open(ctx: Context, itemId: String?): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        if (itemId != null) i.putExtra(MainActivity.EXTRA_ITEM, itemId)
        return PendingIntent.getActivity(ctx, itemId?.hashCode() ?: 0, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun listening(ctx: Context, port: Int): Notification =
        Notification.Builder(ctx, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.listening_title))
            .setContentText(ctx.getString(R.string.listening, port))
            .setContentIntent(open(ctx, null))
            .setOngoing(true)
            .build()

    fun failed(ctx: Context, text: String): Notification =
        Notification.Builder(ctx, CH_RESULT)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.login_failed_title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open(ctx, null))
            .setAutoCancel(true)
            .build()

    fun loginTitle(kind: String): Int = if (kind == KIND_DEVICE_CODE) R.string.device_login_title else R.string.login_title

    fun login(ctx: Context, item: QueueItem) {
        val n = Notification.Builder(ctx, CH_LOGIN)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(loginTitle(item.kind), item.tool))
            .setContentText(ctx.getString(R.string.login_text, item.originHost))
            .setContentIntent(open(ctx, item.id))
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_REMINDER)
            .build()
        post(ctx, loginId(item.id), n)
    }

    fun signing(ctx: Context, item: SigningItem) {
        val i = Intent(ctx, SignActivity::class.java).putExtra(SignActivity.EXTRA_ID, item.id)
        val pi = PendingIntent.getActivity(ctx, item.id.hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(ctx, CH_SIGNING)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.signing_notification_title))
            .setContentText(ctx.getString(R.string.signing_notification_text, Visible.text(item.repo, keepNewlines = false)))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_REMINDER)
            .build()
        post(ctx, loginId(item.id), n)
    }

    fun approval(ctx: Context, item: ApprovalItem) {
        val i = Intent(ctx, ApprovalActivity::class.java).putExtra(ApprovalActivity.EXTRA_ID, item.id)
        val pi = PendingIntent.getActivity(ctx, item.id.hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(ctx, CH_APPROVALS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(ctx.getString(R.string.approval_notification_title, Visible.text(item.tool, keepNewlines = false)))
            .setContentText(ctx.getString(R.string.approval_notification_text, Visible.text(item.sessionLabel.ifEmpty { item.session }, keepNewlines = false), item.tier))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setCategory(Notification.CATEGORY_REMINDER)
            .build()
        post(ctx, loginId(item.id), n)
    }

    fun cancelLogin(ctx: Context, itemId: String) = cancel(ctx, loginId(itemId))

    fun cancel(ctx: Context, id: Int) {
        ctx.getSystemService(NotificationManager::class.java).cancel(id)
    }

    private fun loginId(itemId: String): Int = LOGIN_BASE + (itemId.hashCode() and 0xffff)

    fun post(ctx: Context, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        ctx.getSystemService(NotificationManager::class.java).notify(id, n)
    }
}
