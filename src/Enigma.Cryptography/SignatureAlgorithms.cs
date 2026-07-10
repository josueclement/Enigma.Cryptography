namespace Enigma.Cryptography;

/// <summary>
/// Canonical signature-algorithm names shared across the library (RSA signing and X.509 certificate
/// signing). The values follow the JCA / BouncyCastle standard-algorithm-name convention
/// (lower-case "with", e.g. <c>SHA256withRSA</c>). BouncyCastle resolves these names
/// case-insensitively, but a single source of truth avoids the historical casing drift between the
/// <see cref="PublicKey"/> and <see cref="X509"/> modules.
/// </summary>
public static class SignatureAlgorithms
{
    /// <summary>SHA-1 with RSA (<c>SHA1withRSA</c>).</summary>
    public const string Sha1WithRsa = "SHA1withRSA";

    /// <summary>SHA-256 with RSA (<c>SHA256withRSA</c>). The library-wide default.</summary>
    public const string Sha256WithRsa = "SHA256withRSA";

    /// <summary>SHA-384 with RSA (<c>SHA384withRSA</c>).</summary>
    public const string Sha384WithRsa = "SHA384withRSA";

    /// <summary>SHA-512 with RSA (<c>SHA512withRSA</c>).</summary>
    public const string Sha512WithRsa = "SHA512withRSA";
}
