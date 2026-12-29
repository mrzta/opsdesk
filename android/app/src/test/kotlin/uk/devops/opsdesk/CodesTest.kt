package uk.devops.opsdesk

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CodesTest {
    private val link = "https://vpn.example.com:8090/i/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN_-0#cert=" + "0123456789abcdef".repeat(4)

    /** What the camera gives: a grey room with a code in it, [extra] bytes at the end of each row, and none after the last one. */
    private fun picture(size: Int, extra: Int, dark: Boolean = false, noise: Int = 0): ByteArray {
        val code = QRCodeWriter().encode(link, BarcodeFormat.QR_CODE, size, size)
        val (width, height) = 1280 to 720
        val stride = width + extra
        val random = java.util.Random(1)
        return ByteArray(stride * (height - 1) + width) { i ->
            val x = i % stride - 400
            val y = i / stride - 100
            val light = if (x in 0 until size && y in 0 until size) (if (code[x, y] != dark) 40 else 210) else 120
            (light + if (noise > 0) random.nextInt(2 * noise) - noise else 0).toByte()
        }
    }

    @Test
    fun `the code of an invitation is found in what the camera sees`() {
        for ((name, light) in mapOf("plain" to picture(400, 0), "small" to picture(200, 0), "noisy" to picture(400, 0, noise = 30), "light on dark" to picture(400, 0, dark = true))) {
            assertEquals(name, link, Codes.read(light, 1280, 1280, 720))
        }
        assertEquals("rows with something after them", link, Codes.read(picture(400, 64), 1344, 1280, 720))
    }

    @Test
    fun `a picture without one is nothing`() {
        assertNull(Codes.read(ByteArray(1280 * 720) { 120 }, 1280, 1280, 720))
        assertNull(Codes.read(ByteArray(10), 1280, 1280, 720))
        assertNull(Codes.read(ByteArray(0), 0, 0, 0))
    }
}
