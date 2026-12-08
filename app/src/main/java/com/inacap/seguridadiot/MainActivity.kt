package com.inacap.seguridadiot

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.Settings
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import android.content.pm.PackageManager
import android.security.NetworkSecurityPolicy
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.text.InputType
import android.util.Log
import android.view.WindowManager
import android.widget.*
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.URI

internal object OperatorSession {
    var role: String? = null
}

class MainActivity : AppCompatActivity() {
    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private val io = Mutex()
    private val telemetry by lazy { RegistroTelemetria(applicationContext) }
    private val controls = mutableListOf<MaterialButton>()
    private var link: EnlaceHttp? = null
    private var poll: Job? = null
    private var ping: EnlaceHttp.Command? = null
    private var online = false
    private var busy = false
    private var ok = 0
    private var missed = 0
    private lateinit var connection: TextView
    private lateinit var reading: TextView
    private lateinit var result: TextView
    private lateinit var address: EditText
    private lateinit var secret: EditText
    private val lanPermission = "android.permission.ACCESS_LOCAL_NETWORK"

    private val requestLan = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val role = OperatorSession.role ?: return@registerForActivityResult
        if (granted) {
            connect(role)
        } else if (!shouldShowRequestPermissionRationale(lanPermission)) {
            AlertDialog.Builder(this)
                .setMessage("Para conectar el ESP32, puedes habilitar la red local en los ajustes de la app.")
                .setPositiveButton("Abrir ajustes") { _, _ ->
                    startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
                }
                .setNegativeButton("Cancelar", null)
                .show()
        } else {
            result.text = "Permita el acceso a la red local para conectar el ESP32."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val role = OperatorSession.role
        if (role == null) {
            logout()
            return
        }
        // La captura de la demo se realiza con el APK de depuración.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padding = (20 * resources.displayMetrics.density).toInt()
            setPadding(padding, padding, padding, padding)
        }
        setContentView(ScrollView(this).apply { addView(body) })
        fun label(value: String) = TextView(this).apply { text = value; body.addView(this) }
        fun button(value: String, action: () -> Unit) = MaterialButton(this).apply {
            text = value
            body.addView(this)
            setOnClickListener { action() }
        }
        fun field(value: String, format: Int) = EditText(this).apply {
            hint = value
            inputType = InputType.TYPE_CLASS_TEXT or format
            setSingleLine()
            isSaveEnabled = false
            body.addView(this)
        }
        label("Seguridad IoT · $role")
        address = field("URL del ESP32", InputType.TYPE_TEXT_VARIATION_URI)
        address.setText(intent.getStringExtra("board_url") ?: "http://192.168.4.11/")
        secret = field("Clave del rol (64 caracteres hex)", InputType.TYPE_TEXT_VARIATION_PASSWORD)
        button("Conectar al ESP32") { connect(role) }
        connection = label("Sin conexión")
        reading = label("PIR y luz: sin lectura autenticada")
        if (role == "admin") {
            controls += button("Probar enlace") { command("PING") }
            controls += button("Encender luz (10 s)") { command("LUZ_ON") }
            controls += button("Apagar luz") { command("LUZ_OFF") }
            controls += button("Probar rechazo de firma") { command("PING", invalid = true) }
            controls += button("Probar rechazo de repetición") { command("PING", replay = true) }
        }
        result = label("")
        button("Cerrar sesión") { logout() }
        updateControls()
    }

    private fun logout() {
        OperatorSession.role = null
        startActivity(Intent(this, LoginActivity::class.java).apply {
            intent.getStringExtra("board_url")?.let { putExtra("board_url", it) }
        })
        finish()
    }

    private fun connect(role: String) {
        if (busy) return
        if (Build.VERSION.SDK_INT >= 37 && checkSelfPermission(lanPermission) != PackageManager.PERMISSION_GRANTED) {
            requestLocalNetwork()
            return
        }
        val key = secret.text.toString()
        val endpoint = runCatching {
            val uri = URI(address.text.toString().trim())
            require(uri.scheme == "http" && uri.host != null && uri.port in listOf(-1, 80))
            require(uri.userInfo == null && uri.query == null && uri.fragment == null && uri.path in listOf("", "/"))
            val parts = uri.host.split('.').map { it.toInt() }
            require(parts.size == 4 && parts.all { it in 0..255 })
            require(parts[0] == 10 || parts[0] == 192 && parts[1] == 168 ||
                parts[0] == 172 && parts[1] in 16..31)
            uri.resolve("/").toURL()
        }.getOrNull()
        if (endpoint == null || !key.matches(Regex("[0-9a-fA-F]{64}"))) {
            result.text = "Ingrese una URL HTTP con IPv4 privada y la clave de su rol."
            return
        }
        if (!NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(endpoint.host)) {
            result.text = "La IP no está autorizada para HTTP. Verifique la configuración de red."
            return
        }
        val bytes = ByteArray(32) { key.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        link = EnlaceHttp(endpoint, role, bytes)
        bytes.fill(0)
        secret.text.clear()
        poll?.cancel()
        ping = null
        ok = 0
        missed = 0
        online = false
        connection.text = "Conectando…"
        reading.text = "Esperando lectura autenticada"
        result.text = ""
        updateControls()
        startPolling()
    }

    private fun requestLocalNetwork() {
        if (shouldShowRequestPermissionRationale(lanPermission)) {
            AlertDialog.Builder(this)
                .setMessage("La app necesita acceder a la red local para consultar el ESP32.")
                .setPositiveButton("Continuar") { _, _ -> requestLan.launch(lanPermission) }
                .setNegativeButton("Cancelar", null)
                .show()
        } else {
            requestLan.launch(lanPermission)
        }
    }

    private fun startPolling() {
        val channel = link ?: return
        poll = scope.launch {
            var interval = 2000L
            while (isActive) {
                try {
                    val start = SystemClock.elapsedRealtime()
                    val state = io.withLock { withContext(Dispatchers.IO) { channel.status() } }
                    ok++
                    online = true
                    connection.text = "Enlace autenticado · ${SystemClock.elapsedRealtime() - start} ms · OK $ok / fallos $missed"
                    reading.text = "PIR: ${if (state.motion) "movimiento" else "sin movimiento"} · Luz: ${if (state.light) "encendida" else "apagada"} · Eventos: ${state.events}"
                    withContext(Dispatchers.IO) { runCatching { telemetry.record(state) } }
                    interval = 2000
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    online = false
                    missed++
                    connection.text = "Reconectando · OK $ok / fallos $missed"
                    reading.text = "Lectura en espera de reconexión"
                    interval = (interval * 2).coerceAtMost(16000)
                }
                updateControls()
                delay(interval)
            }
        }
    }

    private fun command(action: String, invalid: Boolean = false, replay: Boolean = false) {
        if (!online || busy || OperatorSession.role != "admin") return
        val channel = link ?: return
        val previous = ping
        if (replay && previous == null) {
            result.text = "Ejecute primero una prueba de enlace válida."
            return
        }
        busy = true
        updateControls()
        scope.launch {
            try {
                val (request, code) = io.withLock {
                    withContext(Dispatchers.IO) {
                        val request = if (replay) checkNotNull(previous) else {
                            val state = channel.status()
                            EnlaceHttp.Command(action, state.boot, state.counter + 1)
                        }
                        request to channel.send(request, invalid)
                    }
                }
                if (!invalid && !replay && code == 200 && action == "PING") ping = request
                val outcome = when {
                    !invalid && !replay && code == 200 -> "200 ACK autenticado"
                    invalid && code == 401 -> "401 firma rechazada"
                    replay && code == 409 -> "409 repetición rechazada"
                    else -> "Respuesta inesperada: HTTP $code"
                }
                result.text = "${request.action} → $outcome"
                Log.i("HZB", "cmd ${request.action} -> $outcome")
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                result.text = "Sin confirmación autenticada. Revise el estado antes de reenviar."
            } finally {
                busy = false
                updateControls()
            }
        }
    }

    private fun updateControls() {
        controls.forEach { it.isEnabled = online && !busy }
    }

    override fun onStart() {
        super.onStart()
        startPolling()
    }

    override fun onStop() {
        poll?.cancel()
        poll = null
        online = false
        updateControls()
        super.onStop()
    }

    override fun onDestroy() {
        scope.cancel()
        if (isFinishing) OperatorSession.role = null
        super.onDestroy()
    }
}
