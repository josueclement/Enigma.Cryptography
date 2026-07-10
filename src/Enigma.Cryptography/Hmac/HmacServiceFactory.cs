using Org.BouncyCastle.Crypto.Digests;

namespace Enigma.Cryptography.Hmac;

/// <summary>
/// Factory for creating HMAC service implementations for the supported digest algorithms.
/// </summary>
/// <remarks>
/// All HMAC implementations are based on the BouncyCastle cryptography library. The key supplied
/// to each factory method is caller-owned and is never cleared by the created service.
/// </remarks>
public sealed class HmacServiceFactory : IHmacServiceFactory
{
    /// <inheritdoc />
    public IHmacService CreateHmacSha1Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize)
        => new HmacService(() => new Sha1Digest(), key, bufferSize);

    /// <inheritdoc />
    public IHmacService CreateHmacSha256Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize)
        => new HmacService(() => new Sha256Digest(), key, bufferSize);

    /// <inheritdoc />
    public IHmacService CreateHmacSha512Service(byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize)
        => new HmacService(() => new Sha512Digest(), key, bufferSize);
}
