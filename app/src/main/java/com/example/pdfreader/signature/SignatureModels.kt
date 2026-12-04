package com.example.pdfreader.signature

import java.util.Date

/** Did the signature's maths check out against the signed bytes? */
enum class Integrity {
    /** Digest and signature both match: the signed bytes are exactly as the signer left them. */
    INTACT,

    /** Digest or signature mismatch: the document was altered, or the signature is damaged. */
    ALTERED,

    /** The signature couldn't be read or uses something this app doesn't support. */
    UNREADABLE,
}

/** Does the signature cover the whole file, or only an earlier version of it? */
enum class Coverage {
    WHOLE_FILE,

    /** Extra content follows the signed bytes (another signature, an edit, form filling...). */
    EARLIER_VERSION,
}

/** Can we tell who the signer is? */
enum class Identity {
    /** Certificate chains to a root trusted by this device and is currently valid. */
    TRUSTED,

    /** Chain doesn't end at a root trusted by this device. */
    UNTRUSTED,

    /** Certificate signed by itself: anyone can create one with any name. */
    SELF_SIGNED,

    /** Chain was fine at the signing time claimed by the signer but has expired since. */
    EXPIRED,

    NOT_YET_VALID,
}

/** Ordered from best to worst: [overallVerdict] relies on this order. */
enum class Verdict {
    /** Intact, covers the whole file, signer trusted. */
    VALID,

    /** Intact, but something deserves attention (see the other fields). */
    CAUTION,

    /** Couldn't be checked. */
    UNSUPPORTED,

    /** The signed content was altered or the signature is damaged. */
    INVALID,
}

data class SignatureResult(
    val index: Int,
    val verdict: Verdict,
    val integrity: Integrity,
    val coverage: Coverage,
    val identity: Identity?,
    val signerName: String?,
    val signerOrganization: String?,
    val issuerName: String?,
    /** Time claimed by the signer's device. Not independently verified (no timestamp check). */
    val signedAt: Date?,
    val reason: String?,
    val location: String?,
    val digestAlgorithm: String?,
    /** SHA-1 / MD5 digests are considered weak. */
    val weakDigest: Boolean,
    /** Short technical detail for the "couldn't verify" case. */
    val problem: String?,
    /** Set when the identity couldn't be confirmed: the certificate the user could choose to trust. */
    val trustCandidate: CertificateInfo? = null,
)

/** The worst verdict in the list, used for the toolbar icon. */
fun List<SignatureResult>.overallVerdict(): Verdict? =
    maxByOrNull { it.verdict.ordinal }?.verdict
