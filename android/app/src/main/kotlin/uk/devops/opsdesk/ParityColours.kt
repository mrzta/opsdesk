package uk.devops.opsdesk

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

/** The colours of the console and the Windows app (frontend/src/style.css): light by day, dark when the phone is. */
private val LIGHT = mapOf(
    "background" to 0xF3F3F3, "surface" to 0xFFFFFF, "raised" to 0xF7F7F7, "line" to 0xE0E0E0, "text" to 0x1B1B1B, "soft" to 0x5D5D5D,
    "accent" to 0x005FB8, "on_accent" to 0xFFFFFF, "good" to 0x0F7B0F, "warning" to 0x8A5100, "bad" to 0xC42B1C, "idle" to 0x868686,
)
private val DARK = mapOf(
    "background" to 0x202020, "surface" to 0x2B2B2B, "raised" to 0x373737, "line" to 0x424242, "text" to 0xFFFFFF, "soft" to 0xC5C5C5,
    "accent" to 0x60CDFF, "on_accent" to 0x000000, "good" to 0x6CCB5F, "warning" to 0xFCD34D, "bad" to 0xFF99A4, "idle" to 0x9A9A9A,
)

/** What a coloured dot means. */
data class ToneColours(val ok: Color, val warn: Color, val bad: Color, val idle: Color)

private class Look(val colours: ColorScheme, val tones: ToneColours)

private fun solid(rgb: Int) = Color(rgb or (0xFF shl 24))

private fun look(from: Map<String, Int>, base: ColorScheme): Look {
    fun c(name: String) = solid(from.getValue(name))
    val colours = base.copy(
        primary = c("accent"),
        onPrimary = c("on_accent"),
        primaryContainer = c("raised"),
        onPrimaryContainer = c("text"),
        inversePrimary = c("on_accent"),
        secondary = c("accent"),
        onSecondary = c("on_accent"),
        secondaryContainer = c("line"),
        onSecondaryContainer = c("text"),
        tertiary = c("accent"),
        onTertiary = c("on_accent"),
        tertiaryContainer = c("line"),
        onTertiaryContainer = c("text"),
        background = c("background"),
        onBackground = c("text"),
        surface = c("background"),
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
        outline = c("idle"),
        outlineVariant = c("line"),
        scrim = Color.Black,
        surfaceBright = c("line"),
        surfaceDim = c("raised"),
        surfaceContainerLowest = c("background"),
        surfaceContainerLow = c("surface"),
        surfaceContainer = c("surface"),
        surfaceContainerHigh = c("surface"),
        surfaceContainerHighest = c("surface"),
    )
    return Look(colours, ToneColours(c("good"), c("warning"), c("bad"), c("idle")))
}

private val DAY by lazy { look(LIGHT, lightColorScheme()) }
private val NIGHT by lazy { look(DARK, darkColorScheme()) }
private val LocalTones = staticCompositionLocalOf { DAY.tones }

/** The sizes of the Windows app; the letters grow with Android's own text size. */
internal object Words {
    val page = TextStyle(fontSize = 26.sp, lineHeight = 1.2.em, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.01).em)
    val status = TextStyle(fontSize = 28.sp, lineHeight = 1.2.em, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.015).em)
    val window = TextStyle(fontSize = 19.sp, lineHeight = 1.25.em, fontWeight = FontWeight.SemiBold)
    val card = TextStyle(fontSize = 15.sp, lineHeight = 1.3.em, fontWeight = FontWeight.SemiBold)
    val name = TextStyle(fontSize = 15.sp, lineHeight = 1.3.em, fontWeight = FontWeight.Normal)
    val text = TextStyle(fontSize = 15.sp, lineHeight = 1.4.em)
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
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(5.dp), // a box to type in
    medium = RoundedCornerShape(5.dp), // a button
    large = RoundedCornerShape(8.dp), // a card
    extraLarge = RoundedCornerShape(8.dp), // a window
)

@Composable
fun ParityTheme(content: @Composable () -> Unit) {
    val look = if (isSystemInDarkTheme()) NIGHT else DAY
    CompositionLocalProvider(LocalTones provides look.tones) {
        MaterialTheme(colorScheme = look.colours, shapes = CORNERS, typography = TYPES, content = content)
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
