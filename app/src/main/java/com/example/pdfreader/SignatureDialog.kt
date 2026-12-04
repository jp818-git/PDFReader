package com.example.pdfreader

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.pdfreader.signature.CertificateInfo
import com.example.pdfreader.signature.Coverage
import com.example.pdfreader.signature.Identity
import com.example.pdfreader.signature.Integrity
import com.example.pdfreader.signature.SignatureResult
import com.example.pdfreader.signature.Verdict
import java.text.DateFormat
import java.util.Date

/** Colour used for a verdict, in both the toolbar icon and the dialog. */
@Composable
fun verdictColor(v: Verdict): Color {
    val dark = isSystemInDarkTheme()
    return when (v) {
        Verdict.VALID -> if (dark) Color(0xFF81C784) else Color(0xFF2E7D32)
        Verdict.CAUTION -> if (dark) Color(0xFFFFB74D) else Color(0xFFB26A00)
        Verdict.UNSUPPORTED -> MaterialTheme.colorScheme.onSurfaceVariant
        Verdict.INVALID -> MaterialTheme.colorScheme.error
    }
}

fun verdictIcon(v: Verdict): ImageVector =
    if (v == Verdict.VALID) Icons.Default.CheckCircle else Icons.Default.Warning

@Composable
fun SignatureDialog(
    signatures: List<SignatureResult>,
    onTrust: (CertificateInfo) -> Unit,
    onManage: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (signatures.size == 1) "Digital signature" else "Digital signatures (${signatures.size})") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                signatures.forEachIndexed { i, s ->
                    if (i > 0) Spacer(Modifier.height(20.dp))
                    SignatureBlock(s, numbered = signatures.size > 1, onTrust = onTrust)
                }
                Spacer(Modifier.height(16.dp))
                Text(
                    "Checked on this device, offline. Certificate revocation is not checked, and the " +
                        "signer is trusted only if their certificate comes from an authority this device trusts or one you chose to trust.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
        dismissButton = { TextButton(onClick = onManage) { Text("Trusted certificates") } },
    )
}

@Composable
private fun SignatureBlock(s: SignatureResult, numbered: Boolean, onTrust: (CertificateInfo) -> Unit) {
    val color = verdictColor(s.verdict)
    Row(verticalAlignment = Alignment.Top) {
        Icon(verdictIcon(s.verdict), contentDescription = null, tint = color, modifier = Modifier.padding(top = 2.dp))
        Spacer(Modifier.width(12.dp))
        Column {
            if (numbered) {
                Text(
                    "Signature ${s.index}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(headline(s.verdict), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = color)
            Spacer(Modifier.height(6.dp))

            s.signerName?.let {
                val who = listOfNotNull(it, s.signerOrganization?.takeIf { org -> org != it }).joinToString(", ")
                Detail("Signed by", who)
            }
            s.issuerName?.let { Detail("Issued by", it) }
            s.signedAt?.let { Detail("Signed on", formatDate(it) + " (as stated by the signer)") }
            s.reason?.let { Detail("Reason", it) }
            s.location?.let { Detail("Location", it) }

            Spacer(Modifier.height(6.dp))
            explain(s).forEach { note ->
                Text("• $note", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 2.dp))
            }
            s.trustCandidate?.let { candidate ->
                TextButton(onClick = { onTrust(candidate) }) { Text("Trust this certificate…") }
            }
        }
    }
}

@Composable
private fun Detail(label: String, value: String) {
    Text("$label: $value", style = MaterialTheme.typography.bodyMedium)
}

private fun headline(v: Verdict) = when (v) {
    Verdict.VALID -> "Valid signature"
    Verdict.CAUTION -> "Signed, with warnings"
    Verdict.UNSUPPORTED -> "Couldn't verify this signature"
    Verdict.INVALID -> "Invalid signature"
}

private fun formatDate(d: Date): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(d)

/** Plain-language explanation of what was (and wasn't) established for this signature. */
private fun explain(s: SignatureResult): List<String> = buildList {
    when (s.integrity) {
        Integrity.ALTERED ->
            add("The document was changed after it was signed, or the signature is damaged. Don't rely on this copy.")
        Integrity.UNREADABLE ->
            add("This signature couldn't be checked" + (s.problem?.let { " ($it)" } ?: "") + ".")
        Integrity.INTACT -> {
            add("The signed content has not been changed.")
            if (s.coverage == Coverage.EARLIER_VERSION) {
                add("Changes were made after this signature was applied (for example another signature or an edit). The signed version itself is intact.")
            }
            when (s.identity) {
                Identity.TRUSTED -> add("The signer's certificate is valid and was issued by an authority this device trusts.")
                Identity.UNTRUSTED -> add("The signer's identity can't be confirmed: the certificate doesn't come from an authority this device trusts.")
                Identity.SELF_SIGNED -> add("The certificate is self-signed, so the name shown could be anyone's.")
                Identity.EXPIRED -> add("The signer's certificate has expired since signing. Without a trusted timestamp, the signing date can't be confirmed.")
                Identity.NOT_YET_VALID -> add("The signer's certificate isn't valid yet. Check this device's date and time.")
                null -> {}
            }
            if (s.weakDigest) {
                add("Uses ${s.digestAlgorithm ?: "an outdated digest"}, which is considered weak.")
            }
        }
    }
}

/** Asks the user to confirm trusting a certificate, showing what they need to check it. */
@Composable
fun TrustConfirmDialog(info: CertificateInfo, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Trust this certificate?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(info.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                info.organization?.takeIf { it != info.name }?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                Text(
                    "Valid until " + DateFormat.getDateInstance(DateFormat.MEDIUM).format(info.validUntil),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(12.dp))
                Text("Fingerprint (SHA-256)", style = MaterialTheme.typography.labelMedium)
                Text(info.fingerprint, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Spacer(Modifier.height(12.dp))
                Text(
                    if (info.selfSigned) {
                        "This certificate vouches only for itself. Trust it only if you know the signer."
                    } else {
                        "Everyone holding a certificate from this authority will appear as a trusted signer."
                    } + " Compare the fingerprint with one the issuer or sender gave you separately before continuing.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        },
        confirmButton = { TextButton(onClick = onConfirm) { Text("Trust") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** The certificates the user has chosen to trust, with a way to take trust back. */
@Composable
fun TrustedCertificatesDialog(
    items: List<CertificateInfo>,
    onRemove: (CertificateInfo) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Trusted certificates") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if (items.isEmpty()) {
                    Text("You haven't trusted any certificates yet.", style = MaterialTheme.typography.bodyMedium)
                }
                items.forEach { info ->
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 4.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(info.name, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                            Text(
                                info.fingerprint.take(23) + "…",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        TextButton(onClick = { onRemove(info) }) { Text("Remove") }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}
