namespace Enigma.Cryptography.Hmac;

/// <summary>
/// Factory interface for creating HMAC services for the supported digest algorithms.
/// </summary>
public interface IHmacServiceFactory
{
    /// <summary>
    /// Creates an HMAC service based on SHA-1 (HMAC-SHA1), producing a 160-bit (20-byte) code.
    /// </summary>
    /// <param name="key">The secret key. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="bufferSize">Size of the internal buffer in bytes for processing streamed data. Default is 4096 bytes (4KB).</param>
    /// <returns>An <see cref="IHmacService"/> instance configured to use HMAC-SHA1.</returns>
    IHmacService CreateHmacSha1Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize);

    /// <summary>
    /// Creates an HMAC service based on SHA-256 (HMAC-SHA256), producing a 256-bit (32-byte) code.
    /// </summary>
    /// <param name="key">The secret key. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="bufferSize">Size of the internal buffer in bytes for processing streamed data. Default is 4096 bytes (4KB).</param>
    /// <returns>An <see cref="IHmacService"/> instance configured to use HMAC-SHA256.</returns>
    IHmacService CreateHmacSha256Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize);

    /// <summary>
    /// Creates an HMAC service based on SHA-512 (HMAC-SHA512), producing a 512-bit (64-byte) code.
    /// </summary>
    /// <param name="key">The secret key. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="bufferSize">Size of the internal buffer in bytes for processing streamed data. Default is 4096 bytes (4KB).</param>
    /// <returns>An <see cref="IHmacService"/> instance configured to use HMAC-SHA512.</returns>
    IHmacService CreateHmacSha512Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize);
}
