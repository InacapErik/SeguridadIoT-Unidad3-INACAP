package com.inacap.seguridadiot

import java.io.IOException
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal class EnlaceHttp(private val endpoint: URL, private val role: String, secret: ByteArray) {
    private val signingKey = SecretKeySpec(secret, "HmacSHA256")
    private val encryptionKey = SecretKeySpec(mac("U3 telemetry AES-256-GCM"), "AES")
    private val random = SecureRandom()

    data class Status(val boot: String, val counter: Long, val motion: Boolean, val light: Boolean, val events: Long)
    data class Command(val action: String, val boot: String, val counter: Long) {
        val message get() = "CMD;$action;$counter;$boot;admin"
    }

    fun status(): Status {
        val nonce = ByteArray(16).also(random::nextBytes).hex()
        val message = "STATUS;$nonce;$role"
        val (code, body) = request("lectura?nonce=$nonce&rol=$role&sig=${mac(message).hex()}")
        if (code != 200) throw IOException("Lectura rechazada (HTTP $code)")
        val fields = open(body, message).split(';')
        require(fields.size == 6 && fields[0] == "STATUS" && fields[1].matches(Regex("[a-f0-9]{32}")))
        require(fields[3] in listOf("0", "1") && fields[4] in listOf("0", "1"))
        return Status(fields[1], fields[2].toLong(), fields[3] == "1", fields[4] == "1", fields[5].toLong())
    }

    fun send(command: Command, invalid: Boolean): Int {
        check(role == "admin")
        val signature = mac(command.message).hex()
        val sent = if (invalid) (if (signature[0] == '0') "1" else "0") + signature.drop(1) else signature
        val (code, body) = request("cmd?accion=${command.action}&n=${command.counter}&boot=${command.boot}&sig=$sent")
        if (code == 200 && open(body, command.message) != "ACK;${command.action};${command.counter};OK") {
            throw IOException("Confirmación inválida")
        }
        return code
    }

    private fun mac(message: String): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(signingKey)
        doFinal(message.toByteArray(Charsets.US_ASCII))
    }

    private fun open(body: String, context: String): String {
        val frame = Base64.getDecoder().decode(body)
        require(frame.size >= 29)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, encryptionKey, GCMParameterSpec(128, frame, 0, 12))
            updateAAD(context.toByteArray(Charsets.US_ASCII))
            doFinal(frame, 12, frame.size - 12).toString(Charsets.UTF_8)
        }
    }

    private fun request(path: String): Pair<Int, String> {
        val connection = URL(endpoint, path).openConnection(Proxy.NO_PROXY) as HttpURLConnection
        try {
            connection.connectTimeout = 2500
            connection.readTimeout = 2500
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            val code = connection.responseCode
            if (code != 200) return code to ""
            val buffer = ByteArray(513)
            connection.inputStream.use { input ->
                var size = 0
                while (size < buffer.size) {
                    val count = input.read(buffer, size, buffer.size - size)
                    if (count == -1) return code to String(buffer, 0, size, Charsets.US_ASCII)
                    size += count
                }
                throw IOException("Respuesta demasiado larga")
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it.toInt() and 255) }
}
