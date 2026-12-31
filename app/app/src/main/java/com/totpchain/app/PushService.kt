package com.totpchain.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

class PushService : FirebaseMessagingService() {
    override fun onNewToken(token: String) {
        val vault = runCatching { Vault(this) }.getOrNull() ?: return
        Thread { vault.pairings().forEach { Relay.updateFcmToken(it, token) } }.start()
    }

    override fun onMessageReceived(message: RemoteMessage) {
        val pid = message.data["pairing_id"] ?: return
        val rid = message.data["request_id"] ?: return
        val pairing = Vault(this).pairing(pid) ?: return // revoked or unknown: ignore
        // Validate before alerting the user, so a forged push cannot cause a prompt.
        val domain = runCatching {
            val env = Relay.fetchRequest(pairing, rid)
            Crypto.open(pairing.appPriv, pairing.addonPub, env, "req", rid).getString("domain")
        }.getOrNull() ?: return
        notify(this, pid, rid, domain)
    }

    companion object {
        const val CHANNEL = "requests"

        fun notify(ctx: Context, pid: String, rid: String, domain: String) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Code requests", NotificationManager.IMPORTANCE_HIGH))
            val intent = Intent(ctx, ApprovalActivity::class.java)
                .putExtra("pairing_id", pid).putExtra("request_id", rid)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            val pi = PendingIntent.getActivity(ctx, rid.hashCode(), intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val n = NotificationCompat.Builder(ctx, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle("Code requested")
                .setContentText("A browser wants a code for $domain")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setTimeoutAfter(120_000)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .setFullScreenIntent(pi, true)
                .build()
            nm.notify(rid.hashCode(), n)
        }
    }
}
