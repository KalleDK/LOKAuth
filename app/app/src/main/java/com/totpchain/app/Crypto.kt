package com.totpchain.app

import com.google.crypto.tink.subtle.Hkdf
import com.google.crypto.tink.subtle.X25519
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Implements docs/PROTOCOL.md. Keys are raw 32-byte X25519 values. */
object Crypto {
    private val rng = SecureRandom()
    private val enc = Base64.getUrlEncoder().withoutPadding()
    private val dec = Base64.getUrlDecoder()

    fun b64(b: ByteArray): String = enc.encodeToString(b)
    fun unb64(s: String): ByteArray = dec.decode(s)

    fun randomB64(n: Int): String = b64(ByteArray(n).also { rng.nextBytes(it) })

    class KeyPair(val pub: String, val priv: String)

    fun generateKeyPair(): KeyPair {
        val priv = X25519.generatePrivateKey()
        return KeyPair(b64(X25519.publicFromPrivate(priv)), b64(priv))
    }

    private fun deriveKey(dh1: ByteArray, dh2: ByteArray, t: String): SecretKeySpec {
        val k = Hkdf.computeHkdf("HmacSha256", dh1 + dh2, ByteArray(0), "totpchain-v1|$t".toByteArray(), 32)
        return SecretKeySpec(k, "AES")
    }

    private fun aad(t: String, id: String, ts: Long, epk: String) = "v1|$t|$id|$ts|$epk".toByteArray()

    fun seal(
        myPriv: String, theirPub: String, t: String, id: String, plaintext: JSONObject,
        ts: Long = System.currentTimeMillis() / 1000,
    ): JSONObject {
        val ephPriv = X25519.generatePrivateKey()
        val epk = b64(X25519.publicFromPrivate(ephPriv))
        val their = unb64(theirPub)
        val key = deriveKey(X25519.computeSharedSecret(unb64(myPriv), their), X25519.computeSharedSecret(ephPriv, their), t)
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        c.updateAAD(aad(t, id, ts, epk))
        val ct = c.doFinal(plaintext.toString().toByteArray())
        return JSONObject().put("id", id).put("t", t).put("ts", ts).put("epk", epk).put("n", b64(nonce)).put("ct", b64(ct))
    }

    fun open(
        myPriv: String, theirPub: String, envelope: JSONObject, expectT: String, expectId: String? = null,
        now: Long = System.currentTimeMillis() / 1000,
    ): JSONObject {
        val id = envelope.getString("id")
        val t = envelope.getString("t")
        val ts = envelope.getLong("ts")
        val epk = envelope.getString("epk")
        require(t == expectT && (expectId == null || id == expectId)) { "unexpected envelope" }
        require(Math.abs(now - ts) <= 120) { "envelope expired" }
        val priv = unb64(myPriv)
        val key = deriveKey(X25519.computeSharedSecret(priv, unb64(theirPub)), X25519.computeSharedSecret(priv, unb64(epk)), t)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, unb64(envelope.getString("n"))))
        c.updateAAD(aad(t, id, ts, epk))
        return JSONObject(String(c.doFinal(unb64(envelope.getString("ct")))))
    }

    /** 6-digit code both sides display to detect key substitution by the server. */
    fun fingerprint(addonPub: String, appPub: String): String {
        val h = MessageDigest.getInstance("SHA-256").digest(unb64(addonPub) + unb64(appPub))
        val n = ((h[0].toLong() and 0xff) shl 24) or ((h[1].toLong() and 0xff) shl 16) or
            ((h[2].toLong() and 0xff) shl 8) or (h[3].toLong() and 0xff)
        return (n % 1_000_000).toString().padStart(6, '0')
    }
}
