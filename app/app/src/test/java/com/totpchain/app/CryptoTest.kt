package com.totpchain.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TotpTest {
    // RFC 6238 appendix B (SHA1 secret "12345678901234567890", 8 digits)
    private val sha1 = Account("", "t", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "SHA1", 8, 30)

    @Test fun rfc6238Vectors() {
        assertEquals("94287082", Totp.code(sha1, 59))
        assertEquals("07081804", Totp.code(sha1, 1111111109))
        assertEquals("89005924", Totp.code(sha1, 1234567890))
    }

    @Test fun parsesUri() {
        val a = Totp.parseUri("otpauth://totp/GitHub:me%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30")
        assertEquals("GitHub", a.issuer)
        assertEquals("me@x.com", a.name)
    }

    @Test fun matchesDomains() {
        val l = listOf(Account("GitHub", "me", "JBSWY3DPEHPK3PXP"), Account("Google", "me", "JBSWY3DPEHPK3PXP"))
        assertEquals(listOf("GitHub"), Totp.matches(l, "www.github.com").map { it.issuer })
    }
}

class CryptoTest {
    private fun rawPriv(pkcs8: String) = Crypto.b64(Crypto.unb64(pkcs8).takeLast(32).toByteArray())

    @Test fun roundTrip() {
        val a = Crypto.generateKeyPair()
        val b = Crypto.generateKeyPair()
        val env = Crypto.seal(a.priv, b.pub, "res", "id1", JSONObject().put("status", "denied"))
        assertEquals("denied", Crypto.open(b.priv, a.pub, env, "res", "id1").getString("status"))
    }

    // Vector produced by the addon (docs/test-vector.json); keys there are pkcs8, the raw key is the last 32 bytes.
    @Test fun opensAddonVector() {
        val v = JSONObject(File("../../docs/test-vector.json").readText())
        val env = v.getJSONObject("envelope")
        val pt = Crypto.open(rawPriv(v.getJSONObject("app").getString("priv")), v.getJSONObject("addon").getString("pub"),
            env, "req", null, now = env.getLong("ts"))
        assertEquals("example.com", pt.getString("domain"))
        assertEquals(7, pt.getInt("emoji"))
        assertEquals(v.getString("fingerprint"),
            Crypto.fingerprint(v.getJSONObject("addon").getString("pub"), v.getJSONObject("app").getString("pub")))
        assertTrue(EMOJIS.size == 64)
    }
}
