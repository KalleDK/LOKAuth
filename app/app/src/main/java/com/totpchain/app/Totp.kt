package com.totpchain.app

import java.net.URI
import java.net.URLDecoder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class Account(
    val issuer: String,
    val name: String,
    val secret: String,
    val algorithm: String = "SHA1",
    val digits: Int = 6,
    val period: Int = 30,
) {
    val label get() = if (issuer.isNotEmpty()) "$issuer ($name)" else name
}

object Totp {
    fun code(a: Account, nowSeconds: Long = System.currentTimeMillis() / 1000): String {
        val algo = "Hmac" + a.algorithm.replace("-", "").uppercase()
        val mac = Mac.getInstance(algo)
        mac.init(SecretKeySpec(base32Decode(a.secret), algo))
        val counter = nowSeconds / a.period
        val msg = ByteArray(8) { i -> (counter shr (8 * (7 - i))).toByte() }
        val h = mac.doFinal(msg)
        val o = h.last().toInt() and 0xf
        val bin = ((h[o].toInt() and 0x7f) shl 24) or ((h[o + 1].toInt() and 0xff) shl 16) or
            ((h[o + 2].toInt() and 0xff) shl 8) or (h[o + 3].toInt() and 0xff)
        var mod = 1
        repeat(a.digits) { mod *= 10 }
        return (bin % mod).toString().padStart(a.digits, '0')
    }

    fun secondsLeft(a: Account, now: Long = System.currentTimeMillis() / 1000) = a.period - (now % a.period).toInt()

    fun base32Decode(s: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val clean = s.uppercase().filter { it != '=' && !it.isWhitespace() && it != '-' }
        var buffer = 0
        var bits = 0
        val out = ArrayList<Byte>()
        for (c in clean) {
            val v = alphabet.indexOf(c)
            require(v >= 0) { "invalid base32" }
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                out.add(((buffer shr (bits - 8)) and 0xff).toByte())
                bits -= 8
            }
        }
        return out.toByteArray()
    }

    /** Parses otpauth://totp/Issuer:name?secret=…&issuer=…&algorithm=…&digits=…&period=… */
    fun parseUri(uri: String): Account {
        val u = URI(uri)
        require(u.scheme == "otpauth" && u.host == "totp") { "not a TOTP otpauth URI" }
        val params = (u.rawQuery ?: "").split("&").filter { it.contains("=") }.associate {
            val (k, v) = it.split("=", limit = 2)
            k to URLDecoder.decode(v, "UTF-8")
        }
        val label = URLDecoder.decode(u.rawPath.removePrefix("/"), "UTF-8")
        val labelIssuer = label.substringBefore(":", "")
        val name = label.substringAfter(":")
        val secret = requireNotNull(params["secret"]) { "missing secret" }
        base32Decode(secret)
        return Account(
            issuer = params["issuer"] ?: labelIssuer,
            name = name.trim(),
            secret = secret,
            algorithm = (params["algorithm"] ?: "SHA1").uppercase(),
            digits = params["digits"]?.toInt() ?: 6,
            period = params["period"]?.toInt() ?: 30,
        )
    }

    /** Accounts whose issuer or name relates to the domain (e.g. "github.com" ~ "GitHub"). */
    fun matches(accounts: List<Account>, domain: String): List<Account> {
        val d = domain.lowercase().removePrefix("www.")
        val parts = d.split(".")
        val main = if (parts.size >= 2) parts[parts.size - 2] else d
        return accounts.filter {
            val hay = (it.issuer + " " + it.name).lowercase()
            hay.contains(d) || (main.length >= 3 && hay.contains(main))
        }
    }
}
