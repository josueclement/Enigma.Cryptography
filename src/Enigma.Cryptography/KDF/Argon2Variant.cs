namespace Enigma.Cryptography.KDF;

/// <summary>
/// Argon2 variant. The underlying integer values match BouncyCastle's Argon2 type constants
/// (<c>Argon2Parameters.Argon2d/Argon2i/Argon2id</c>).
/// </summary>
public enum Argon2Variant
{
    /// <summary>
    /// Argon2d — data-dependent memory access. Maximizes resistance to GPU cracking but is not
    /// side-channel resistant; suited to settings with no side-channel threat.
    /// </summary>
    Argon2d = 0x00,

    /// <summary>
    /// Argon2i — data-independent memory access. Side-channel resistant, intended for password
    /// hashing and key derivation from passwords.
    /// </summary>
    Argon2i = 0x01,

    /// <summary>
    /// Argon2id — hybrid of Argon2i and Argon2d. The recommended general-purpose default.
    /// </summary>
    Argon2id = 0x02
}
