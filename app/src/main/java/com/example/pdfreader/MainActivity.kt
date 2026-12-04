package com.example.pdfreader

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private var incoming by mutableStateOf<Uri?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (intent?.action == Intent.ACTION_VIEW) incoming = intent.data

        setContent {
            LitePdfTheme {
                Surface(Modifier.fillMaxSize()) {
                    App(incoming = incoming, onConsumed = { incoming = null })
                }
            }
        }
    }
}

@Composable
private fun App(incoming: Uri?, onConsumed: () -> Unit) {
    val context = LocalContext.current
    val prefs = remember { Prefs(context) }
    val scope = rememberCoroutineScope()

    var doc by remember { mutableStateOf<PdfController?>(null) }
    var openUri by remember { mutableStateOf<Uri?>(null) }
    var title by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var recents by remember { mutableStateOf(prefs.recents()) }
    var pwUri by remember { mutableStateOf<Uri?>(null) }
    var pwWrong by remember { mutableStateOf(false) }

    fun closeDoc() {
        doc?.close()
        doc = null
        openUri = null
        recents = prefs.recents()
    }

    fun openPdf(uri: Uri, password: String? = null) {
        scope.launch {
            error = null
            try {
                val d = withContext(Dispatchers.IO) { PdfController.open(context, uri, password) }
                val name = withContext(Dispatchers.IO) { displayName(context, uri) }
                doc?.close()
                doc = d
                openUri = uri
                title = name
                pwUri = null
                pwWrong = false
                prefs.addRecent(uri, name)
            } catch (e: CancellationException) {
                throw e
            } catch (e: PasswordException) {
                pwUri = uri
                pwWrong = e.wrong
            } catch (e: Exception) {
                pwUri = null
                error = e.message ?: "Couldn't open this file."
                prefs.removeRecent(uri.toString())
                recents = prefs.recents()
            }
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            runCatching {
                context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            openPdf(uri)
        }
    }

    // PDF opened from another app
    LaunchedEffect(incoming) {
        incoming?.let { openPdf(it); onConsumed() }
    }

    BackHandler(enabled = doc != null) { closeDoc() }

    pwUri?.let { target ->
        PasswordDialog(
            wrong = pwWrong,
            onSubmit = { openPdf(target, it) },
            onCancel = { pwUri = null; pwWrong = false },
        )
    }

    val d = doc
    val u = openUri
    if (d != null && u != null) {
        ViewerScreen(
            uri = u,
            title = title,
            doc = d,
            prefs = prefs,
            onClose = { closeDoc() },
            onShare = {
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "application/pdf"
                    putExtra(Intent.EXTRA_STREAM, u)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(send, null))
            },
        )
    } else {
        HomeScreen(
            recents = recents,
            error = error,
            onPick = { picker.launch(arrayOf("application/pdf")) },
            onOpenRecent = { openPdf(Uri.parse(it.uri)) },
            onRemove = { prefs.removeRecent(it.uri); recents = prefs.recents() },
            onClear = { prefs.clearRecents(); recents = prefs.recents() },
        )
    }
}

private fun displayName(context: Context, uri: Uri): String {
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0)?.let { return it }
        }
    }
    return uri.lastPathSegment?.substringAfterLast('/') ?: "document.pdf"
}

@Composable
fun LitePdfTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val ctx = LocalContext.current
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(ctx) else dynamicLightColorScheme(ctx)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colors, content = content)
}