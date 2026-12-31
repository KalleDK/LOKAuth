package com.totpchain.app

import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private class Pending(val pairing: Pairing, val rid: String, val domain: String, val emoji: Int)

class ApprovalActivity : FragmentActivity() {
    private lateinit var vault: Vault

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = Vault(this)
        val pid = intent.getStringExtra("pairing_id")
        val rid = intent.getStringExtra("request_id")
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    var pending by remember { mutableStateOf<Pending?>(null) }
                    var error by remember { mutableStateOf<String?>(null) }
                    LaunchedEffect(Unit) {
                        try {
                            val p = vault.pairing(pid ?: "") ?: error("Unknown or revoked browser")
                            val pt = withContext(Dispatchers.IO) {
                                val env = Relay.fetchRequest(p, rid ?: "")
                                Crypto.open(p.appPriv, p.addonPub, env, "req", rid)
                            }
                            pending = Pending(p, rid!!, pt.getString("domain"), pt.getInt("emoji"))
                        } catch (e: Exception) {
                            error = e.message ?: "Request unavailable or expired"
                        }
                    }
                    when {
                        error != null -> Column(Modifier.padding(24.dp)) {
                            Text(error!!)
                            Button(onClick = { finish() }) { Text("Close") }
                        }
                        pending != null -> Approval(pending!!)
                        else -> Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }
                    }
                }
            }
        }
    }

    @Composable
    private fun Approval(p: Pending) {
        val scope = rememberCoroutineScope()
        val accounts = remember {
            val all = vault.accounts()
            Totp.matches(all, p.domain).ifEmpty { all }
        }
        var selected by remember { mutableStateOf(accounts.firstOrNull()) }
        // The correct icon plus two distinct decoys, shuffled.
        val choices = remember {
            (EMOJIS.indices.filter { it != p.emoji }.shuffled().take(2) + p.emoji).shuffled()
        }

        fun respond(payload: JSONObject) {
            scope.launch {
                runCatching {
                    withContext(Dispatchers.IO) {
                        Relay.putResponse(p.pairing, p.rid, Crypto.seal(p.pairing.appPriv, p.pairing.addonPub, "res", p.rid, payload))
                    }
                    vault.touchPairing(p.pairing.id)
                }.onFailure { Toast.makeText(this@ApprovalActivity, "Could not send: ${it.message}", Toast.LENGTH_LONG).show() }
                finish()
            }
        }

        fun approve(a: Account) {
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Approve code for ${p.domain}")
                .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    respond(JSONObject().put("status", "approved").put("code", Totp.code(a)).put("account", a.label))
                }
            }).authenticate(info)
        }

        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Code requested for", style = MaterialTheme.typography.bodyMedium)
            Text(p.domain, style = MaterialTheme.typography.headlineSmall)
            if (accounts.isEmpty()) Text("No accounts stored.")
            accounts.forEach { a ->
                Row(Modifier.fillMaxWidth().selectable(selected == a, onClick = { selected = a }), verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected == a, onClick = { selected = a })
                    Text(a.label)
                }
            }
            Text("Tap the icon shown in your browser:")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                choices.forEach { idx ->
                    OutlinedButton(
                        enabled = selected != null,
                        onClick = {
                            if (idx == p.emoji) approve(selected!!)
                            else respond(JSONObject().put("status", "denied"))
                        },
                    ) { Text(EMOJIS[idx], fontSize = 36.sp) }
                }
            }
            TextButton(onClick = { respond(JSONObject().put("status", "denied")) }) { Text("Deny") }
        }
    }
}
