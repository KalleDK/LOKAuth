package com.totpchain.app

import android.Manifest
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

class MainActivity : FragmentActivity() {
    private lateinit var vault: Vault

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = Vault(this)
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { Root() } } }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun Root() {
        val notifPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
        LaunchedEffect(Unit) { notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS) }
        var tab by remember { mutableIntStateOf(0) }
        Column(Modifier.statusBarsPadding()) {
            TabRow(tab) {
                Tab(tab == 0, { tab = 0 }, text = { Text("Accounts") })
                Tab(tab == 1, { tab = 1 }, text = { Text("Browsers") })
            }
            if (tab == 0) Accounts() else Browsers()
        }
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_LONG).show()

    @Composable
    private fun Accounts() {
        var accounts by remember { mutableStateOf(vault.accounts()) }
        var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
        var manual by remember { mutableStateOf(false) }
        LaunchedEffect(Unit) { while (true) { now = System.currentTimeMillis() / 1000; delay(1000) } }

        fun add(uri: String) {
            runCatching { Totp.parseUri(uri.trim()) }
                .onSuccess { vault.addAccount(it); accounts = vault.accounts() }
                .onFailure { toast("Invalid code: ${it.message}") }
        }
        val scan = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let(::add) }

        Column(Modifier.padding(16.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { scan.launch(ScanOptions().setBeepEnabled(false).setOrientationLocked(false)) }) { Text("Scan QR") }
                OutlinedButton(onClick = { manual = true }) { Text("Enter URI") }
            }
            LazyColumn(Modifier.padding(top = 12.dp)) {
                items(accounts) { a ->
                    var confirmDelete by remember { mutableStateOf(false) }
                    Column(Modifier.fillMaxWidth().clickable { confirmDelete = true }.padding(vertical = 8.dp)) {
                        Text(a.label, style = MaterialTheme.typography.bodyMedium)
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(Totp.code(a, now).chunked(3).joinToString(" "), fontSize = 30.sp)
                            Text("${Totp.secondsLeft(a, now)}s")
                        }
                    }
                    if (confirmDelete) AlertDialog(
                        onDismissRequest = { confirmDelete = false },
                        title = { Text("Delete ${a.label}?") },
                        confirmButton = { TextButton({ vault.removeAccount(a); accounts = vault.accounts(); confirmDelete = false }) { Text("Delete") } },
                        dismissButton = { TextButton({ confirmDelete = false }) { Text("Cancel") } },
                    )
                }
            }
        }
        if (manual) {
            var text by remember { mutableStateOf("") }
            AlertDialog(
                onDismissRequest = { manual = false },
                title = { Text("otpauth:// URI") },
                text = { OutlinedTextField(text, { text = it }) },
                confirmButton = { TextButton({ add(text); manual = false }) { Text("Add") } },
                dismissButton = { TextButton({ manual = false }) { Text("Cancel") } },
            )
        }
    }

    @Composable
    private fun Browsers() {
        val scope = rememberCoroutineScope()
        var pairings by remember { mutableStateOf(vault.pairings()) }
        var sas by remember { mutableStateOf<String?>(null) }

        fun pair(qr: String) {
            scope.launch {
                runCatching {
                    val o = JSONObject(qr)
                    require(o.getInt("v") == 1)
                    val server = o.getString("s").trimEnd('/')
                    val kp = Crypto.generateKeyPair()
                    val fcm = Relay.fcmToken()
                    val token = withContext(Dispatchers.IO) {
                        Relay.createPairing(server, o.getString("id"), o.getString("pub"), o.getString("tok"), kp.pub, fcm)
                    }
                    vault.addPairing(Pairing(o.getString("id"), o.optString("name", "Browser"), server,
                        o.getString("pub"), kp.pub, kp.priv, token, System.currentTimeMillis() / 1000))
                    pairings = vault.pairings()
                    sas = Crypto.fingerprint(o.getString("pub"), kp.pub)
                }.onFailure { toast("Pairing failed: ${it.message}") }
            }
        }
        val scan = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let(::pair) }
        val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT) }

        Column(Modifier.padding(16.dp)) {
            Button(onClick = { scan.launch(ScanOptions().setBeepEnabled(false).setPrompt("Scan the QR shown by the browser addon")) }) { Text("Add browser") }
            LazyColumn(Modifier.padding(top = 12.dp)) {
                items(pairings) { p ->
                    var confirm by remember { mutableStateOf(false) }
                    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(p.name)
                            Text("Paired ${fmt.format(Date(p.createdAt * 1000))}" +
                                if (p.lastUsed > 0) ", last used ${fmt.format(Date(p.lastUsed * 1000))}" else "",
                                style = MaterialTheme.typography.bodySmall)
                            Text("Code ${Crypto.fingerprint(p.addonPub, p.appPub)}", style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton({ confirm = true }) { Text("Revoke") }
                    }
                    if (confirm) AlertDialog(
                        onDismissRequest = { confirm = false },
                        title = { Text("Revoke ${p.name}?") },
                        text = { Text("This browser can no longer request codes.") },
                        confirmButton = {
                            TextButton({
                                confirm = false
                                scope.launch {
                                    val ok = withContext(Dispatchers.IO) { Relay.revoke(p) }
                                    vault.removePairing(p.id) // the key is gone either way: requests can no longer be decrypted
                                    pairings = vault.pairings()
                                    if (!ok) toast("Removed locally; server could not be reached")
                                }
                            }) { Text("Revoke") }
                        },
                        dismissButton = { TextButton({ confirm = false }) { Text("Cancel") } },
                    )
                }
            }
        }
        sas?.let {
            AlertDialog(
                onDismissRequest = { sas = null },
                title = { Text("Verify code") },
                text = { Text("The browser shows this code. If it differs, revoke the browser.\n\n$it", fontSize = 20.sp) },
                confirmButton = { TextButton({ sas = null }) { Text("OK") } },
            )
        }
    }
}
