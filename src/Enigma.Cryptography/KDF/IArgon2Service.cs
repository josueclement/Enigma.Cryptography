namespace Enigma.Cryptography.KDF;

/// <summary>
/// Defines the contract for Argon2 key derivation operations.
/// </summary>
public interface IArgon2Service
{
    /// <summary>
    /// Generates a cryptographic key using the Argon2 password-based key derivation function.
    /// </summary>
    /// <param name="size">The size of the derived key in bytes.</param>
    /// <param name="passwordBytes">The password bytes to derive the key from. The caller is responsible for clearing this array when no longer needed.</param>
    /// <param name="salt">The cryptographic salt to use.</param>
    /// <param name="iterations">The number of iterations (time cost). Default is 10.</param>
    /// <param name="parallelism">The degree of parallelism. Default is 4.</param>
    /// <param name="memoryPowOfTwo">The memory size as power of 2. Default is 16 (64 MiB).</param>
    /// <param name="argon2Variant">The Argon2 variant. Default is <see cref="Argon2Variant.Argon2id"/>.</param>
    /// <param name="argon2Version">The Argon2 version. Default is <see cref="Argon2Version.Version13"/>.</param>
    /// <returns>The derived key as a byte array of the specified size.</returns>
    /// <exception cref="System.ArgumentNullException"><paramref name="passwordBytes"/> or <paramref name="salt"/> is <c>null</c>.</exception>
    /// <exception cref="System.ArgumentException"><paramref name="size"/>, <paramref name="iterations"/>, <paramref name="parallelism"/>, or <paramref name="memoryPowOfTwo"/> is not greater than zero.</exception>
    byte[] GenerateKey(
        int size,
        byte[] passwordBytes,
        byte[] salt,
        int iterations = 10,
        int parallelism = 4,
        int memoryPowOfTwo = 16,
        Argon2Variant argon2Variant = Argon2Variant.Argon2id,
        Argon2Version argon2Version = Argon2Version.Version13);
}
