namespace Enigma.Cryptography.KDF;

/// <summary>
/// Pseudorandom function (PRF) used by PBKDF2. PBKDF2's PRF is an HMAC over the selected digest,
/// so each value maps to PBKDF2-HMAC-&lt;digest&gt; (see RFC 8018).
/// </summary>
public enum Pbkdf2Prf
{
    /// <summary>HMAC-SHA-1. The historical default; not broken, but SHA-256 or stronger is recommended for new use.</summary>
    HmacSha1,

    /// <summary>HMAC-SHA-256. Recommended for new use.</summary>
    HmacSha256,

    /// <summary>HMAC-SHA-384.</summary>
    HmacSha384,

    /// <summary>HMAC-SHA-512.</summary>
    HmacSha512,
}
