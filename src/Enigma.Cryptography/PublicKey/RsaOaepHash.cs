namespace Enigma.Cryptography.PublicKey;

/// <summary>
/// Hash algorithm used by RSA OAEP (Optimal Asymmetric Encryption Padding).
/// The selected digest is used both as the OAEP hash and as the MGF1 mask-generation hash.
/// </summary>
public enum RsaOaepHash
{
    /// <summary>SHA-1. Provided for interoperability with legacy peers; SHA-256 or stronger is recommended for new use.</summary>
    Sha1,

    /// <summary>SHA-256. The recommended default.</summary>
    Sha256,

    /// <summary>SHA-384.</summary>
    Sha384,

    /// <summary>SHA-512.</summary>
    Sha512,
}
