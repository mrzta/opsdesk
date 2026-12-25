package uk.devops.opsdesk

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt

/** The server's colour schemes, as in frontend/src/schemes.json (a test compares them). */
object ParityColours {
    val KEYS = listOf(
        "background", "surface", "raised", "line", "text", "soft",
        "accent", "button", "button_text", "good", "warning", "bad",
    )

    /** In the order of [KEYS]. */
    private val TABLE = mapOf(
        "slate" to "0a0e16 1c2637 212c3f 2a374d eef1f6 a9b4c6 adc0ea a9c4f7 0b1220 34d399 fbbf24 fb7185",
        "warm" to "14110e 26201b 2a241e 3a3128 f4ece2 bfb1a0 e6d3b3 f4e6cc 21180c 63cfae f3bf5b ff8264",
        "soft" to "1e1c1a 292623 33302b 3d3934 d6d0c7 b0aaa0 cdbb9b d6c7aa 221b12 84b59a d4b26a dc8d7f",
        "grey" to "1d1e1e 282a29 323534 3c403e d0d3d1 a3a8a5 a3c2b2 b7d2c5 16211c 72b795 d1b36f dd8b82",
        "forest" to "0f1a15 182820 1f3329 294234 d5e2da 9bb3a6 8fc7a8 a7d8ba 102016 72d39f e0b568 f08d7e",
        "ocean" to "0c1720 132433 1a3043 234058 d3e2ee 98b3c8 7fb8d6 9ed0e8 0c1c28 6fc9a8 e0b76c ef8d86",
        "plum" to "1a1220 261b30 31233e 413052 e2d5ec b3a1c2 c39bd8 d6b3e8 23122d 77c6a0 ddb36f ee8b8f",
        "sand" to "1e1a14 2a251c 352f23 453d2e e4dccb b5ab97 d3b57a e3c98f 261d0d 7fc19a e6b766 e98d7c",
        "ink" to "08090a 121416 191c1f 252a2e f2f4f5 aeb6bc 7fa6e0 a8c4f0 081018 4fd3a1 f0c060 ff8a8a",
        "rose" to "1e1418 2a1c22 34232b 45303a ecd9df bfa4ae d39ab3 e6b3c7 28121c 78c29f dfb56f ff8b7a",
    )

    val IDS: Set<String> get() = TABLE.keys

    /** The colours of [scheme] without their transparency; an unknown one is "warm", as on the server. */
    fun of(scheme: String?): Map<String, Int> =
        KEYS.zip((TABLE[scheme] ?: TABLE.getValue("warm")).split(' ').map { it.toInt(16) }).toMap()

    /** [part] of [b] mixed into [a], as packaging/make-schemes.py does. */
    fun mix(a: Int, b: Int, part: Double): Int = listOf(16, 8, 0).sumOf { shift ->
        val from = (a shr shift) and 0xFF
        val to = (b shr shift) and 0xFF
        (from * (1 - part) + to * part).roundToInt() shl shift
    }
}

/** What a coloured dot means. */
data class ToneColours(val ok: Color, val warn: Color, val bad: Color, val idle: Color)

private class Look(val colours: ColorScheme, val tones: ToneColours)

private fun solid(rgb: Int) = Color(rgb or (0xFF shl 24))

private fun look(scheme: String?): Look {
    val all = ParityColours.of(scheme)
    fun c(name: String) = solid(all.getValue(name))
    val page = Color(DeskBridge.colour(scheme))
    val idle = solid(ParityColours.mix(all.getValue("soft"), all.getValue("line"), 0.20))
    val colours = darkColorScheme(
        primary = c("button"),
        onPrimary = c("button_text"),
        primaryContainer = c("raised"),
        onPrimaryContainer = c("text"),
        inversePrimary = c("button_text"),
        secondary = c("accent"),
        onSecondary = c("button_text"),
        secondaryContainer = c("line"),
        onSecondaryContainer = c("text"),
        tertiary = c("accent"),
        onTertiary = c("button_text"),
        tertiaryContainer = c("line"),
        onTertiaryContainer = c("text"),
        background = page,
        onBackground = c("text"),
        surface = page,
        onSurface = c("text"),
        surfaceVariant = c("raised"),
        onSurfaceVariant = c("soft"),
        surfaceTint = c("accent"),
        inverseSurface = c("text"),
        inverseOnSurface = c("background"),
        error = c("bad"),
        onError = c("background"),
        errorContainer = c("raised"),
        onErrorContainer = c("bad"),
        outline = idle,
        outlineVariant = c("line"),
        scrim = Color.Black,
        surfaceBright = c("line"),
        surfaceDim = c("background"),
        surfaceContainerLowest = c("background"),
        surfaceContainerLow = c("surface"),
        surfaceContainer = c("surface"),
        surfaceContainerHigh = c("surface"),
        surfaceContainerHighest = c("surface"),
    )
    return Look(colours, ToneColours(c("good"), c("warning"), c("bad"), idle))
}

private val LocalTones = staticCompositionLocalOf { look(null).tones }

/** The sizes of desktop/internal/window/app.css; the letters grow with Android's own text size. */
internal object Words {
    val page = TextStyle(fontSize = 21.sp, lineHeight = 1.2.em, fontWeight = FontWeight.Bold, letterSpacing = (-0.01).em)
    val status = TextStyle(fontSize = 25.sp, lineHeight = 1.15.em, fontWeight = FontWeight.Bold, letterSpacing = (-0.015).em)
    val statusLong = TextStyle(fontSize = 20.sp, lineHeight = 1.15.em, fontWeight = FontWeight.Bold, letterSpacing = (-0.01).em)
    val window = TextStyle(fontSize = 17.sp, lineHeight = 1.25.em, fontWeight = FontWeight.Bold)
    val card = TextStyle(fontSize = 15.sp, lineHeight = 1.3.em, fontWeight = FontWeight.Bold)
    val name = TextStyle(fontSize = 14.sp, lineHeight = 1.3.em, fontWeight = FontWeight.Bold)
    val text = TextStyle(fontSize = 14.sp, lineHeight = 1.4.em)
    val small = TextStyle(fontSize = 13.sp, lineHeight = 1.4.em)
    val button = TextStyle(fontSize = 15.sp, lineHeight = 1.2.em, fontWeight = FontWeight.SemiBold)
    val input = TextStyle(fontSize = 16.sp, lineHeight = 1.4.em)
}

private val TYPES = Typography(
    headlineSmall = Words.window,
    titleLarge = Words.card,
    bodyLarge = Words.text,
    bodyMedium = Words.text,
    bodySmall = Words.small,
    labelLarge = Words.button,
)

private val CORNERS = Shapes(
    extraSmall = RoundedCornerShape(7.dp),
    small = RoundedCornerShape(9.dp),
    medium = RoundedCornerShape(10.dp),
    large = RoundedCornerShape(11.dp),
    extraLarge = RoundedCornerShape(14.dp),
)

/**
 * The native pages have the colours of the screens, as the Windows app's own pages do; always dark. Until there is
 * a [server] those of a new server count. The content stays in one place whichever colours apply: moving it would
 * load the WebView again.
 */
@Composable
fun ParityTheme(scheme: String?, server: Boolean, content: @Composable () -> Unit) {
    val id = scheme.takeIf { server }
    val own = remember(id) { look(id) }
    CompositionLocalProvider(LocalTones provides own.tones) {
        MaterialTheme(colorScheme = own.colours, shapes = CORNERS, typography = TYPES, content = content)
    }
}

@Composable
fun toneColour(tone: Tone): Color {
    val own = LocalTones.current
    return when (tone) {
        Tone.OK -> own.ok
        Tone.WARN -> own.warn
        Tone.BAD -> own.bad
        Tone.WAIT, Tone.IDLE -> own.idle
    }
}
