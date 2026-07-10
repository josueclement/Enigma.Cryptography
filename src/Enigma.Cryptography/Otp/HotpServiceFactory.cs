using Enigma.Cryptography.Hmac;
using System;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Factory for creating HOTP (RFC 4226) services. Delegates HMAC computation to an
/// <see cref="IHmacServiceFactory"/> supplied at construction.
/// </summary>
public sealed class HotpServiceFactory : IHotpServiceFactory
{
    private readonly IHmacServiceFactory _hmacServiceFactory;

    /// <summary>
    /// Initializes a new instance of the <see cref="HotpServiceFactory"/> class.
    /// </summary>
    /// <param name="hmacServiceFactory">Factory used to create the HMAC services backing the HOTP generator.</param>
    /// <exception cref="ArgumentNullException"><paramref name="hmacServiceFactory"/> is <c>null</c>.</exception>
    public HotpServiceFactory(IHmacServiceFactory hmacServiceFactory)
    {
        _hmacServiceFactory = hmacServiceFactory ?? throw new ArgumentNullException(nameof(hmacServiceFactory));
    }

    /// <inheritdoc />
    public IHotpService CreateHotpService(byte[] secret, int digits = 6, OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
        => new HotpService(_hmacServiceFactory, secret, digits, algorithm);
}
