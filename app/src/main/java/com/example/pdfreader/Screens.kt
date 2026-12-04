package com.example.pdfreader

import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChanged
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.launch
import com.example.pdfreader.signature.CertificateInfo
import com.example.pdfreader.signature.SignatureChecker
import com.example.pdfreader.signature.SignatureResult
import com.example.pdfreader.signature.TrustedCertificateStore
import com.example.pdfreader.signature.overallVerdict
import kotlin.math.min
import kotlin.math.roundToInt

// ───────────────────────── Home ─────────────────────────

@Composable
fun HomeScreen(
    recents: List<Recent>,
    error: String?,
    onPick: () -> Unit,
    onOpenRecent: (Recent) -> Unit,
    onRemove: (Recent) -> Unit,
    onClear: () -> Unit,
) {
    Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().padding(16.dp)) {
        Text("PDF Reader", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Fast, simple, private. Open a PDF here, or tap one in any app.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(top = 4.dp, bottom = 16.dp),
        )
        Button(onClick = onPick, modifier = Modifier.fillMaxWidth()) { Text("Open a PDF") }

        if (error != null) {
            Text(
                error,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(top = 12.dp),
            )
        }

        Row(
            Modifier.fillMaxWidth().padding(top = 24.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Recent", style = MaterialTheme.typography.titleMedium)
            if (recents.isNotEmpty()) TextButton(onClick = onClear) { Text("Clear") }
        }

        if (recents.isEmpty()) {
            Text(
                "Files you open will show up here.",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = 8.dp),
            )
        } else {
            LazyColumn {
                items(recents, key = { it.uri }) { r ->
                    ListItem(
                        headlineContent = { Text(r.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        trailingContent = {
                            IconButton(onClick = { onRemove(r) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Remove from recent")
                            }
                        },
                        modifier = Modifier.clickable { onOpenRecent(r) },
                    )
                }
            }
        }
    }
}

// ───────────────────────── Viewer ─────────────────────────

@OptIn(FlowPreview::class)
@Composable
fun ViewerScreen(
    uri: Uri,
    title: String,
    doc: PdfController,
    prefs: Prefs,
    onClose: () -> Unit,
    onShare: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState(
        initialFirstVisibleItemIndex = prefs.lastPage(uri).coerceIn(0, (doc.pageCount - 1).coerceAtLeast(0))
    )

    var keepOn by remember { mutableStateOf(prefs.keepScreenOn) }
    var showBars by remember { mutableStateOf(true) }
    var menuOpen by remember { mutableStateOf(false) }
    var showGoTo by remember { mutableStateOf(false) }

    // Digital signatures are checked in the background; results are shown from the toolbar.
    val appContext = LocalContext.current.applicationContext
    val trustStore = remember { TrustedCertificateStore(appContext) }
    var trustVersion by remember { mutableStateOf(0) } // bumped when the trusted list changes, to re-check
    val signatures by produceState<List<SignatureResult>>(emptyList(), uri, trustVersion) {
        value = SignatureChecker.check(appContext, uri)
    }
    var showSignatures by remember { mutableStateOf(false) }
    var trustPrompt by remember { mutableStateOf<CertificateInfo?>(null) }
    var showTrusted by remember { mutableStateOf(false) }

    // Zoom state: `scale` is live while pinching; `settled` triggers sharp re-render.
    var scale by remember { mutableFloatStateOf(1f) }
    var settled by remember { mutableFloatStateOf(1f) }
    var panX by remember { mutableFloatStateOf(0f) }

    val current by remember { derivedStateOf { listState.firstVisibleItemIndex } }

    // Hide toolbars shortly after opening. If signatures turn up, show them a bit longer so
    // the status icon is noticed.
    val hasSignatures = signatures.isNotEmpty()
    LaunchedEffect(hasSignatures) {
        if (hasSignatures) showBars = true
        delay(if (hasSignatures) 4500 else 2500)
        showBars = false
    }

    // Remember reading position
    LaunchedEffect(listState) {
        snapshotFlow { listState.firstVisibleItemIndex }.debounce(500).collect { prefs.saveLastPage(uri, it) }
    }

    // Keep screen on
    val view = LocalView.current
    DisposableEffect(keepOn) {
        view.keepScreenOn = keepOn
        onDispose { view.keepScreenOn = false }
    }

    BoxWithConstraints(
        Modifier.fillMaxSize().background(Color(0xFFB5B5B5))
    ) {
        val viewW = constraints.maxWidth.toFloat()
        val viewH = constraints.maxHeight.toFloat()

        // Keep pages clear of the status/navigation bars so they sit in the visible area.
        val density = LocalDensity.current
        val bars = WindowInsets.systemBars.asPaddingValues()
        val pageGap = 14.dp
        val topPad = pageGap + bars.calculateTopPadding()
        val bottomPad = pageGap + bars.calculateBottomPadding()
        val availH = (viewH - with(density) { (topPad + bottomPad).toPx() }).coerceAtLeast(1f)

        // A single-page document is fitted entirely on screen and centred (both ways).
        // Multi-page documents keep fit-to-width continuous scrolling.
        val single = doc.pageCount == 1
        val firstRatio by produceState(0f, doc) { if (doc.pageCount == 1) value = doc.ratio(0) }
        val baseW = when {
            !single -> viewW
            firstRatio > 0f -> min(viewW, availH / firstRatio)
            else -> 0f // page shape not known yet (a few milliseconds)
        }
        // How far the page may be panned sideways: only once it is wider than the screen.
        val maxPanFor = { s: Float -> ((baseW * s - viewW) / 2f).coerceAtLeast(0f) }

        Box(
            Modifier
                .fillMaxSize()
                // Two-finger pinch zoom + pan. Runs in the Initial pass so the list doesn't steal it.
                .pointerInput(viewW, baseW) {
                    awaitEachGesture {
                        awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
                        do {
                            val event = awaitPointerEvent(PointerEventPass.Initial)
                            val pressed = event.changes.count { it.pressed }
                            if (pressed >= 2) {
                                // Two fingers: pinch zoom + pan
                                scale = (scale * event.calculateZoom()).coerceIn(1f, 5f)
                                val maxPan = maxPanFor(scale)
                                panX = (panX + event.calculatePan().x).coerceIn(-maxPan, maxPan)
                                event.changes.forEach { if (it.positionChanged()) it.consume() }
                            } else if (pressed == 1 && scale > 1.02f) {
                                // One finger while zoomed: move sideways. Not consumed, so
                                // the list still scrolls up/down at the same time.
                                val maxPan = maxPanFor(scale)
                                panX = (panX + event.calculatePan().x).coerceIn(-maxPan, maxPan)
                            }
                        } while (event.changes.any { it.pressed })
                        settled = scale
                    }
                }
                // Double-tap = toggle zoom, single tap = toggle toolbars
                .pointerInput(Unit) {
                    detectTapGestures(
                        onDoubleTap = {
                            val target = if (scale > 1.05f) 1f else 2.5f
                            scale = target; settled = target; panX = 0f
                        },
                        onTap = { showBars = !showBars },
                    )
                }
        ) {
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(top = topPad, bottom = bottomPad),
                // Arrangement.Center only has an effect while the content is shorter than the
                // screen, so a zoomed-in single page still scrolls normally.
                verticalArrangement = if (single) Arrangement.Center else Arrangement.spacedBy(pageGap),
            ) {
                items(count = doc.pageCount, key = { it }) { i ->
                    PageItem(doc, i, widthPx = baseW * scale, renderPx = baseW * settled, panX = panX)
                }
            }
        }

        // Top bar
        AnimatedVisibility(showBars, modifier = Modifier.align(Alignment.TopCenter)) {
            Surface(color = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f), tonalElevation = 3.dp) {
                Row(
                    Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                    Text(
                        title,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.titleMedium,
                    )
                    signatures.overallVerdict()?.let { verdict ->
                        IconButton(onClick = { showSignatures = true }) {
                            Icon(
                                verdictIcon(verdict),
                                contentDescription = "Digital signatures",
                                tint = verdictColor(verdict),
                            )
                        }
                    }
                    IconButton(onClick = onShare) {
                        Icon(Icons.Default.Share, contentDescription = "Share")
                    }
                    Box {
                        IconButton(onClick = { menuOpen = true }) {
                            Icon(Icons.Default.MoreVert, contentDescription = "More")
                        }
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            DropdownMenuItem(
                                text = { Text("Go to page…") },
                                onClick = { menuOpen = false; showGoTo = true },
                            )
                            DropdownMenuItem(
                                text = { Text(if (keepOn) "Keep screen on: on" else "Keep screen on: off") },
                                onClick = { keepOn = !keepOn; prefs.keepScreenOn = keepOn; menuOpen = false },
                            )
                        }
                    }
                }
            }
        }

        // Bottom page counter (transparent)
        AnimatedVisibility(showBars, modifier = Modifier.align(Alignment.BottomCenter)) {
            Text(
                "${current + 1} / ${doc.pageCount}",
                modifier = Modifier.navigationBarsPadding().padding(bottom = 12.dp),
                color = Color.Black,
                style = MaterialTheme.typography.titleMedium.copy(
                    shadow = Shadow(
                        color = Color.White,
                        offset = Offset(0f, 0f),
                        blurRadius = 10f,
                    )
                ),
            )
        }
    }

    if (showSignatures) {
        SignatureDialog(
            signatures = signatures,
            onTrust = { trustPrompt = it },
            onManage = { showTrusted = true },
            onDismiss = { showSignatures = false },
        )
    }
    trustPrompt?.let { info ->
        TrustConfirmDialog(
            info = info,
            onConfirm = { trustStore.add(info.certificate); trustVersion++; trustPrompt = null },
            onDismiss = { trustPrompt = null },
        )
    }
    if (showTrusted) {
        var items by remember { mutableStateOf(trustStore.list()) }
        TrustedCertificatesDialog(
            items = items,
            onRemove = { trustStore.remove(it.fingerprint); items = trustStore.list(); trustVersion++ },
            onDismiss = { showTrusted = false },
        )
    }

    if (showGoTo) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showGoTo = false },
            title = { Text("Go to page") },
            text = {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it.filter(Char::isDigit).take(6) },
                    label = { Text("1 – ${doc.pageCount}") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    text.toIntOrNull()?.let { n ->
                        scope.launch { listState.scrollToItem((n - 1).coerceIn(0, doc.pageCount - 1)) }
                    }
                    showGoTo = false
                }) { Text("Go") }
            },
            dismissButton = { TextButton(onClick = { showGoTo = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun PageItem(
    doc: PdfController,
    index: Int,
    widthPx: Float,
    renderPx: Float,
    panX: Float,
) {
    val density = LocalDensity.current

    val ratio by produceState(1.414f, doc, index) {
        val r = doc.ratio(index)
        if (r > 0f) value = r
    }

    // Render at the settled zoom, rounded to 256px buckets, capped to protect memory.
    val bucket = ((renderPx / 256f).roundToInt() * 256).coerceIn(256, 2560)
    val bitmap by produceState<android.graphics.Bitmap?>(null, doc, index, bucket) {
        doc.render(index, bucket)?.let { value = it } // keep the previous bitmap while a sharper one loads
    }

    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Box(
            Modifier
                .requiredWidth(with(density) { widthPx.toDp() })
                .aspectRatio(1f / ratio)
                .offset { IntOffset(panX.roundToInt(), 0) }
                .shadow(6.dp)
                .border(1.dp, Color(0xFF8A8A8A))
                .background(Color.White)
        ) {
            bitmap?.let { bmp ->
                val img = remember(bmp) { bmp.asImageBitmap() }
                Image(
                    bitmap = img,
                    contentDescription = "Page ${index + 1}",
                    modifier = Modifier.fillMaxSize(),
                    contentScale = ContentScale.FillBounds,
                )
            }
        }
    }
}