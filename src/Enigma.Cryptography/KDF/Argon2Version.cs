namespace Enigma.Cryptography.KDF;

/// <summary>
/// Argon2 algorithm version. The underlying integer values match BouncyCastle's Argon2 version
/// constants (<c>Argon2Parameters.Version10/Version13</c>).
/// </summary>
public enum Argon2Version
{
    /// <summary>
    /// Version 1.0 (0x10). Provided for compatibility with legacy hashes.
    /// </summary>
    Version10 = 0x10,

    /// <summary>
    /// Version 1.3 (0x13) — the current Argon2 version and the recommended default.
    /// </summary>
    Version13 = 0x13
}
