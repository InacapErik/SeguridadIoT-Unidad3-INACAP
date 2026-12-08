package com.inacap.seguridadiot

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.Bundle
import android.widget.EditText
import android.widget.LinearLayout
import android.text.InputType
import android.view.WindowManager
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.os.CountDownTimer
import android.util.Base64
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.textfield.TextInputEditText
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

class LoginActivity : AppCompatActivity() {

    private val maxAttempts = 3
    private val lockoutDurationMs = 30_000L // 30 segundos de bloqueo
    private val prefsName = "SeguridadIoT_AuthPrefs"
    private val keyFailedAttempts = "failed_attempts"
    private val keyLockoutUntil = "lockout_until"

    private lateinit var dbHelper: UserDatabaseHelper
    private var lockoutTimer: CountDownTimer? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // La captura de la demo se realiza con el APK de depuración.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        setContentView(R.layout.activity_login)

        dbHelper = UserDatabaseHelper(this)
        val prefs = getSharedPreferences(prefsName, Context.MODE_PRIVATE)

        val etUsername = findViewById<TextInputEditText>(R.id.etUsername)
        val etPassword = findViewById<TextInputEditText>(R.id.etPassword)
        etPassword.isSaveEnabled = false
        val btnLogin = findViewById<MaterialButton>(R.id.btnLogin)
        val tvLoginStatus = findViewById<TextView>(R.id.tvLoginStatus)

        var configured = false
        btnLogin.isEnabled = false
        lifecycleScope.launch {
            configured = withContext(Dispatchers.IO) { dbHelper.isInitialized() }
            checkAndApplyLockout(prefs, btnLogin, tvLoginStatus)
            tvLoginStatus.text = if (configured) "Ingrese sus credenciales." else "Pulse Ingresar para configurar las cuentas."
        }

        btnLogin.setOnClickListener {
            if (!configured) {
                configureAccounts {
                    configured = true
                    tvLoginStatus.text = "Ingrese como admin u operador."
                }
                return@setOnClickListener
            }
            val now = System.currentTimeMillis()
            val lockoutUntil = prefs.getLong(keyLockoutUntil, 0L)

            if (now < lockoutUntil) {
                checkAndApplyLockout(prefs, btnLogin, tvLoginStatus)
                return@setOnClickListener
            }

            val user = etUsername.text.toString().trim()
            val pass = etPassword.text.toString()

            if (user.isEmpty() || pass.isEmpty() || pass.length > 128) {
                Toast.makeText(this, "Complete usuario y contraseña", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            btnLogin.isEnabled = false
            etPassword.text?.clear()
            lifecycleScope.launch {
                if (withContext(Dispatchers.IO) { dbHelper.validateCredentials(user, pass) }) {
                    prefs.edit().clear().apply()
                    OperatorSession.role = user
                    startActivity(Intent(this@LoginActivity, MainActivity::class.java).apply {
                        intent.getStringExtra("board_url")?.let { putExtra("board_url", it) }
                    })
                    finish()
                } else {
                    val failures = prefs.getInt(keyFailedAttempts, 0) + 1
                    if (failures >= maxAttempts) {
                        prefs.edit().putInt(keyFailedAttempts, 0)
                            .putLong(keyLockoutUntil, System.currentTimeMillis() + lockoutDurationMs).apply()
                        checkAndApplyLockout(prefs, btnLogin, tvLoginStatus)
                    } else {
                        prefs.edit().putInt(keyFailedAttempts, failures).apply()
                        tvLoginStatus.text = "Credenciales inválidas. Intentos restantes: ${maxAttempts - failures}"
                        btnLogin.isEnabled = true
                    }
                }
            }
        }
    }


    private fun configureAccounts(ready: () -> Unit) {
        val fields = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        fun password(label: String) = EditText(this).apply {
            hint = label
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSaveEnabled = false
            setSingleLine()
            fields.addView(this)
        }
        val admin = password("Contraseña de admin")
        val operator = password("Contraseña de operador")
        val dialog = AlertDialog.Builder(this)
            .setTitle("Configurar acceso local")
            .setMessage("Use dos contraseñas distintas de 12 a 128 caracteres.")
            .setView(fields)
            .setPositiveButton("Guardar", null)
            .setNegativeButton("Cancelar", null)
            .create()
        dialog.show()
        val save = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
        save.setOnClickListener {
            val first = admin.text.toString()
            val second = operator.text.toString()
            if (first.length !in 12..128 || second.length !in 12..128 || first == second) {
                operator.error = "Use contraseñas distintas de 12 a 128 caracteres."
                return@setOnClickListener
            }
            save.isEnabled = false
            val cancel = dialog.getButton(AlertDialog.BUTTON_NEGATIVE)
            cancel.isEnabled = false
            dialog.setCancelable(false)
            lifecycleScope.launch {
                try {
                    withContext(Dispatchers.IO) { dbHelper.initialize(first, second) }
                    admin.text.clear()
                    operator.text.clear()
                    dialog.dismiss()
                    ready()
                } catch (_: android.database.SQLException) {
                    save.isEnabled = true
                    cancel.isEnabled = true
                    dialog.setCancelable(true)
                    operator.error = "No se pudieron guardar las cuentas."
                }
            }
        }
    }

    private fun checkAndApplyLockout(
        prefs: android.content.SharedPreferences,
        btnLogin: MaterialButton,
        tvLoginStatus: TextView
    ) {
        val remainingMs = prefs.getLong(keyLockoutUntil, 0L) - System.currentTimeMillis()
        if (remainingMs > 0) {
            btnLogin.isEnabled = false
            lockoutTimer?.cancel()
            lockoutTimer = object : CountDownTimer(remainingMs, 1000) {
                override fun onTick(millisUntilFinished: Long) {
                    val sec = (millisUntilFinished / 1000) + 1
                    tvLoginStatus.text = "Acceso bloqueado: Reintente en ${sec}s"
                }

                override fun onFinish() {
                    btnLogin.isEnabled = true
                    tvLoginStatus.text = "Tiempo de bloqueo finalizado. Puede reintentar."
                }
            }.start()
        } else {
            btnLogin.isEnabled = true
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        lockoutTimer?.cancel()
    }
}

private class UserDatabaseHelper(context: Context) : SQLiteOpenHelper(context, "SeguridadIoT_Users.db", null, 2) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE users (
                username TEXT PRIMARY KEY,
                salt_b64 TEXT NOT NULL,
                hash_b64 TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // La versión anterior solo incluía las cuentas de demostración públicas.
        if (oldVersion == 1) db.delete("users", null, null)
    }

    fun isInitialized(): Boolean = readableDatabase.rawQuery("SELECT 1 FROM users LIMIT 1", null).use {
        it.moveToFirst()
    }

    fun initialize(admin: String, operator: String) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            if (!isInitialized()) {
                insertUserWithPBKDF2(db, "admin", admin)
                insertUserWithPBKDF2(db, "operador", operator)
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun insertUserWithPBKDF2(db: SQLiteDatabase, username: String, plainPass: String) {
        val salt = ByteArray(16)
        SecureRandom().nextBytes(salt)
        val hash = pbkdf2(plainPass, salt)

        val values = ContentValues().apply {
            put("username", username)
            put("salt_b64", Base64.encodeToString(salt, Base64.NO_WRAP))
            put("hash_b64", Base64.encodeToString(hash, Base64.NO_WRAP))
        }
        db.insertOrThrow("users", null, values)
    }

    fun validateCredentials(username: String, plainPass: String): Boolean {
        val db = readableDatabase
        val cursor = db.rawQuery(
            "SELECT salt_b64, hash_b64 FROM users WHERE username = ?",
            arrayOf(username)
        )
        cursor.use {
            if (!it.moveToFirst()) {
                pbkdf2(plainPass, ByteArray(16))
                return false
            }
            val salt = Base64.decode(it.getString(0), Base64.NO_WRAP)
            val expectedHash = Base64.decode(it.getString(1), Base64.NO_WRAP)
            val candidateHash = pbkdf2(plainPass, salt)
            return MessageDigest.isEqual(expectedHash, candidateHash)
        }
    }

    private fun pbkdf2(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, 600_000, 256)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return try {
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
