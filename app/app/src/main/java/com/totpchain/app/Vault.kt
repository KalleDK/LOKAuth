package com.totpchain.app

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject

data class Pairing(
    val id: String,
    val name: String,
    val server: String,
    val addonPub: String,
    val appPub: String,
    val appPriv: String,
    val appToken: String,
    val createdAt: Long,
    var lastUsed: Long = 0,
)

/** Accounts and pairing keys, encrypted at rest with an Android Keystore master key. */
class Vault(ctx: Context) {
    private val prefs = EncryptedSharedPreferences.create(
        ctx, "vault",
        MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    @Synchronized
    fun accounts(): List<Account> {
        val arr = JSONArray(prefs.getString("accounts", "[]"))
        return (0 until arr.length()).map {
            val o = arr.getJSONObject(it)
            Account(o.getString("issuer"), o.getString("name"), o.getString("secret"),
                o.getString("algorithm"), o.getInt("digits"), o.getInt("period"))
        }
    }

    @Synchronized
    fun saveAccounts(list: List<Account>) {
        val arr = JSONArray()
        list.forEach {
            arr.put(JSONObject().put("issuer", it.issuer).put("name", it.name).put("secret", it.secret)
                .put("algorithm", it.algorithm).put("digits", it.digits).put("period", it.period))
        }
        prefs.edit().putString("accounts", arr.toString()).apply()
    }

    fun addAccount(a: Account) = saveAccounts(accounts() + a)
    fun removeAccount(a: Account) = saveAccounts(accounts().filter { it != a })

    @Synchronized
    fun pairings(): List<Pairing> {
        val arr = JSONArray(prefs.getString("pairings", "[]"))
        return (0 until arr.length()).map {
            val o = arr.getJSONObject(it)
            Pairing(o.getString("id"), o.getString("name"), o.getString("server"), o.getString("addonPub"),
                o.getString("appPub"), o.getString("appPriv"), o.getString("appToken"),
                o.getLong("createdAt"), o.optLong("lastUsed", 0))
        }
    }

    @Synchronized
    private fun savePairings(list: List<Pairing>) {
        val arr = JSONArray()
        list.forEach {
            arr.put(JSONObject().put("id", it.id).put("name", it.name).put("server", it.server)
                .put("addonPub", it.addonPub).put("appPub", it.appPub).put("appPriv", it.appPriv)
                .put("appToken", it.appToken).put("createdAt", it.createdAt).put("lastUsed", it.lastUsed))
        }
        prefs.edit().putString("pairings", arr.toString()).apply()
    }

    fun pairing(id: String) = pairings().firstOrNull { it.id == id }
    fun addPairing(p: Pairing) = savePairings(pairings() + p)
    fun removePairing(id: String) = savePairings(pairings().filter { it.id != id })
    fun touchPairing(id: String) = savePairings(pairings().map { if (it.id == id) it.copy(lastUsed = System.currentTimeMillis() / 1000) else it })
}
