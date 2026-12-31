package com.totpchain.app

import com.google.firebase.messaging.FirebaseMessaging
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

class Gone : Exception("pairing revoked")

object Relay {
    private class Resp(val code: Int, val body: String)

    private fun call(url: String, method: String, token: String?, body: JSONObject?): Resp {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 10_000
        c.readTimeout = 20_000
        token?.let { c.setRequestProperty("Authorization", "Bearer $it") }
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(body.toString().toByteArray()) }
        }
        val code = c.responseCode
        val text = (if (code < 400) c.inputStream else c.errorStream)?.use { String(it.readBytes()) } ?: ""
        c.disconnect()
        return Resp(code, text)
    }

    suspend fun fcmToken(): String = suspendCancellableCoroutine { cont ->
        FirebaseMessaging.getInstance().token
            .addOnSuccessListener { cont.resume(it) }
            .addOnFailureListener { cont.resumeWithException(it) }
    }

    /** Registers the pairing with the server; returns the app token. */
    fun createPairing(server: String, id: String, addonPub: String, addonToken: String, appPub: String, fcm: String): String {
        val r = call("$server/v1/pairings", "POST", null, JSONObject().put("id", id).put("addon_pub", addonPub)
            .put("addon_token", addonToken).put("app_pub", appPub).put("fcm_token", fcm))
        check(r.code == 201) { "server returned ${r.code}" }
        return JSONObject(r.body).getString("app_token")
    }

    fun fetchRequest(p: Pairing, rid: String): JSONObject {
        val r = call("${p.server}/v1/pairings/${p.id}/requests/$rid", "GET", p.appToken, null)
        if (r.code == 410) throw Gone()
        check(r.code == 200) { "server returned ${r.code}" }
        return JSONObject(r.body)
    }

    fun putResponse(p: Pairing, rid: String, envelope: JSONObject) {
        val r = call("${p.server}/v1/pairings/${p.id}/requests/$rid/response", "PUT", p.appToken, envelope)
        check(r.code == 204) { "server returned ${r.code}" }
    }

    /** Best effort: the pairing is removed locally by the caller regardless. */
    fun revoke(p: Pairing): Boolean = runCatching {
        call("${p.server}/v1/pairings/${p.id}", "DELETE", p.appToken, null).code in listOf(204, 404, 410)
    }.getOrDefault(false)

    fun updateFcmToken(p: Pairing, token: String) {
        runCatching { call("${p.server}/v1/pairings/${p.id}/fcm-token", "PUT", p.appToken, JSONObject().put("fcm_token", token)) }
    }
}
