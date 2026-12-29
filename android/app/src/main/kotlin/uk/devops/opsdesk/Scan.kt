package uk.devops.opsdesk

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import android.util.Size
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.lifecycle.awaitInstance
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.CancellationException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Finds a QR code in a picture. It happens on this phone, and no picture is kept. */
object Codes {
    private val HINTS = mapOf(DecodeHintType.TRY_HARDER to true)

    /** The text of the code in the light and dark of a picture, [stride] bytes for each row, or null. A code can also be light on dark. */
    fun read(light: ByteArray, stride: Int, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || stride < width || light.size < stride * (height - 1) + width) return null
        val picture = PlanarYUVLuminanceSource(light.copyOf(stride * height), stride, height, 0, 0, width, height, false)
        return read(picture) ?: read(picture.invert())
    }

    private fun read(picture: LuminanceSource): String? = try {
        QRCodeReader().decode(BinaryBitmap(HybridBinarizer(picture)), HINTS).text
    } catch (_: ReaderException) {
        null
    }
}

/** Looks at what the camera sees until there is a code, and says that once. */
private class CodeFinder(private val found: (String) -> Unit) : ImageAnalysis.Analyzer {
    private val done = AtomicBoolean()

    override fun analyze(image: ImageProxy) = image.use {
        if (done.get()) return@use
        val plane = it.planes[0]
        val light = ByteArray(plane.buffer.remaining()).also(plane.buffer::get)
        val text = Codes.read(light, plane.rowStride, it.width, it.height)
        if (text != null && done.compareAndSet(false, true)) found(text)
    }
}

internal fun hasCamera(context: Context) = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)

private fun mayLook(context: Context) = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

/** The page with the camera. [onType] is the way on without it. */
@Composable
internal fun ScanPage(onFound: (String) -> Unit, onType: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    var may by remember { mutableStateOf(mayLook(context)) }
    var refused by remember { mutableStateOf(false) }
    var broken by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        may = it
        refused = !it
    }
    LaunchedEffect(Unit) { if (!may) ask.launch(Manifest.permission.CAMERA) }
    LifecycleResumeEffect(Unit) { // it can be allowed in Android's settings meanwhile
        may = mayLook(context)
        onPauseOrDispose {}
    }
    BackHandler { onClose() }
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        BackRow("Back", onClose)
        Column(
            Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 12.dp),
            Arrangement.spacedBy(16.dp),
            Alignment.CenterHorizontally,
        ) {
            Text("Scan the code", Modifier.semantics { heading() }, style = Words.page)
            val frame = RoundedCornerShape(8.dp)
            Box(
                Modifier.fillMaxWidth().aspectRatio(1f).clip(frame).background(Color.Black).border(1.dp, MaterialTheme.colorScheme.outlineVariant, frame),
                Alignment.Center,
            ) {
                if (may && !broken) {
                    CameraView(onFound) { broken = true }
                    Box(Modifier.fillMaxSize(0.68f).border(3.dp, Color.White, RoundedCornerShape(12.dp)))
                }
            }
            when {
                broken -> Notice(Tone.BAD, "No picture", "The camera of this phone could not be opened. Another app may be using it.")
                refused && !may -> Notice(
                    Tone.WARN,
                    "The camera is off for this app",
                    "Allow it in Android's settings to scan. The app only looks for the code, and keeps no picture.",
                    "Open the settings",
                    { context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:${context.packageName}".toUri())) },
                )
                else -> Text(
                    "Point it at the code of your invitation. Whoever runs your server shows it on the server's web page.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    style = Words.text,
                )
            }
            Press("Enter it by hand", onType, kind = PressKind.LINK)
        }
    }
}

@Composable
private fun CameraView(onFound: (String) -> Unit, onBroken: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val found by rememberUpdatedState(onFound)
    val broken by rememberUpdatedState(onBroken)
    val view = remember {
        PreviewView(context).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE // the round corners cut this one only
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }
    val worker = remember { Executors.newSingleThreadExecutor() }
    var provider by remember { mutableStateOf<ProcessCameraProvider?>(null) }
    LaunchedEffect(owner) {
        try {
            val cameras = ProcessCameraProvider.awaitInstance(context)
            provider = cameras
            val preview = Preview.Builder().build().apply { surfaceProvider = view.surfaceProvider }
            val sizes = ResolutionSelector.Builder()
                .setResolutionStrategy(ResolutionStrategy(Size(1280, 720), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER)).build()
            val look = ImageAnalysis.Builder().setResolutionSelector(sizes).build()
            look.setAnalyzer(worker, CodeFinder { text -> ContextCompat.getMainExecutor(context).execute { found(text) } })
            val back = CameraSelector.DEFAULT_BACK_CAMERA
            cameras.unbindAll()
            cameras.bindToLifecycle(owner, if (cameras.hasCamera(back)) back else CameraSelector.DEFAULT_FRONT_CAMERA, preview, look)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) { // each maker's camera fails in its own way, and there is another way in
            context.app.log.warn("camera", "The camera could not be opened: ${e.javaClass.simpleName}")
            broken()
        }
    }
    DisposableEffect(Unit) {
        onDispose {
            provider?.unbindAll()
            worker.shutdown()
        }
    }
    AndroidView({ view }, Modifier.fillMaxSize().semantics { contentDescription = "What the camera sees" })
}
