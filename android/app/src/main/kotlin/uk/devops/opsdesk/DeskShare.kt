package uk.devops.opsdesk

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri

/** Hands a saved download to another app. */
object DeskShare {
    /** Shares a saved file (`content:` URI only) via Android's share sheet. */
    fun shareFile(context: Context, uri: Uri, mimeType: String, title: String = "Share file"): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mimeType.ifBlank { "application/octet-stream" }
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return try {
            context.startActivity(Intent.createChooser(send, title).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }

    /** Opens a saved `content:` URI (for example a PDF or image) in another Android app. */
    fun openFile(context: Context, uri: Uri, mimeType: String): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val view = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType.ifBlank { "*/*" })
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            context.startActivity(view)
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }
}
