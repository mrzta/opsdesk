package uk.devops.opsdesk

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

/** The dark colours of the page, as in frontend/src/style.css, so that nothing changes on the way between the two. */
object ParityColours {
    private val ALL = mapOf(
        "background" to 0x14110E, "surface" to 0x26201B, "raised" to 0x2A241E, "line" to 0x3A3128, "text" to 0xF4ECE2, "soft" to 0xBFB1A0,
        "accent" to 0xE6D3B3, "button" to 0xF4E6CC, "button_text" to 0x21180C, "good" to 0x63CFAE, "warning" to 0xF3BF5B, "bad" to 0xFF8264,
        "idle" to 0xA49788,
    )

    fun of(name: String): Int = ALL.getValue(name)
}

/** What a coloured dot means. */
data class ToneColours(val ok: Color, val warn: Color, val bad: Color, val idle: Color)

private class Look(val colours: ColorScheme, val tones: ToneColours)

private fun solid(rgb: Int) = Color(rgb or (0xFF shl 24))

private val LOOK: Look by lazy {
    fun c(name: String) = solid(ParityColours.of(name))
    val page = Color(DeskBridge.PAGE)
    val idle = c("idle")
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
    Look(colours, ToneColours(c("good"), c("warning"), c("bad"), idle))
}

private val LocalTones = staticCompositionLocalOf { LOOK.tones }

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

/** Always dark, as the page inside the app. */
@Composable
fun ParityTheme(content: @Composable () -> Unit) = CompositionLocalProvider(LocalTones provides LOOK.tones) {
    MaterialTheme(colorScheme = LOOK.colours, shapes = CORNERS, typography = TYPES, content = content)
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
