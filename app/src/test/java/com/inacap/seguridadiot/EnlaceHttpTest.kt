package com.inacap.seguridadiot

import com.sun.net.httpserver.HttpServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.InetSocketAddress
import java.net.URL
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class EnlaceHttpTest {
    private val testKey = ByteArray(32) { it.toByte() }
    private val boot = "0123456789abcdef0123456789abcdef"

    @Test
    fun authenticatesReadingAndDecodesState() {
        withReading { link ->
            assertEquals(EnlaceHttp.Status(boot, 10, true, false, 23), link.status())
        }
    }

    @Test
    fun rejectsAReadingAuthenticatedForAnotherRequest() {
        withReading(mismatch = true) { link ->
            assertThrows(AEADBadTagException::class.java) { link.status() }
        }
    }

    private fun withReading(mismatch: Boolean = false, check: (EnlaceHttp) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/lectura") { request ->
            request.use {
                val args = it.requestURI.rawQuery.split('&').associate { item ->
                    item.substringBefore('=') to item.substringAfter('=')
                }
                val canonical = "STATUS;${args.getValue("nonce")};operador"
                val expected = mac(canonical).joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
                if (args["sig"] != expected || args["rol"] != "operador") {
                    it.sendResponseHeaders(401, -1)
                } else {
                    val iv = ByteArray(12)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(mac("U3 telemetry AES-256-GCM"), "AES"),
                        GCMParameterSpec(128, iv))
                    cipher.updateAAD((if (mismatch) "${canonical}X" else canonical).toByteArray())
                    val payload = Base64.getEncoder().encode(iv + cipher.doFinal("STATUS;$boot;10;1;0;23".toByteArray()))
                    it.sendResponseHeaders(200, payload.size.toLong())
                    it.responseBody.write(payload)
                }
            }
        }
        server.start()
        try {
            check(EnlaceHttp(URL("http://127.0.0.1:${server.address.port}/"), "operador", testKey))
        } finally {
            server.stop(0)
        }
    }

    private fun mac(value: String): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(testKey, "HmacSHA256"))
        doFinal(value.toByteArray())
    }
}
