package uk.devops.opsdesk

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// The parts that make the pages look like the app for Windows (WinUI 3): the logo, the light behind the page and the one big button.

/** The shield with the keyhole of static/icon.svg, drawn on the same field of 512 by 512. The app's icon has it too (drawable/ic_foreground.xml). */
private val SHIELD = ImageVector.Builder(defaultWidth = 512.dp, defaultHeight = 512.dp, viewportWidth = 512f, viewportHeight = 512f)
    .addPath(
        addPathNodes(
            "M256 104 392 156v100c0 88-58 140-136 168-78-28-136-80-136-168V156Z" +
                "M238.2 275A34 34 0 1 1 273.8 275L282 336H230Z",
        ),
        pathFillType = PathFillType.EvenOdd,
        fill = SolidColor(Color.White),
    ).build()

private val BLUE = Brush.verticalGradient(listOf(Color(0xFF3D9BFF), Color(0xFF0060DF)))

@Composable
internal fun Logo(size: Dp) {
    val corners = RoundedCornerShape(22)
    Box(Modifier.size(size).shadow(size / 9, corners, ambientColor = Color(0xFF0060DF), spotColor = Color(0xFF0060DF)).background(BLUE, corners)) {
        Image(SHIELD, null, Modifier.fillMaxSize())
    }
}

/** The page behind everything: a little of the accent falls in from above, as behind a window on Windows. */
@Composable
internal fun Mica(content: @Composable () -> Unit) = Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
    val light = MaterialTheme.colorScheme.primary.copy(alpha = 0.09f)
    Box(Modifier.fillMaxSize().background(Brush.verticalGradient(0f to light, 0.45f to Color.Transparent))) { content() }
}

/** The one button of a page that has nothing else. While [busy] it turns and does nothing. */
@Composable
internal fun BigPress(label: String, sign: ImageVector, busy: Boolean, onClick: () -> Unit) {
    val colours = MaterialTheme.colorScheme
    Button(
        onClick = { if (!busy) onClick() },
        modifier = Modifier.fillMaxWidth().heightIn(min = 60.dp),
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, colours.onPrimary.copy(alpha = 0.14f)),
        colors = ButtonDefaults.buttonColors(containerColor = colours.primary, contentColor = colours.onPrimary),
        contentPadding = PaddingValues(horizontal = 24.dp, vertical = 12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            if (busy) {
                CircularProgressIndicator(Modifier.size(22.dp), color = colours.onPrimary, strokeWidth = 2.5.dp, trackColor = Color.Transparent)
            } else {
                Icon(sign, null, Modifier.size(24.dp))
            }
            Text(label, style = Words.button.copy(fontSize = 17.sp))
        }
    }
}
