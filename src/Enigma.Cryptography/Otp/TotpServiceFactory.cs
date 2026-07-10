using System;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Factory for creating TOTP (RFC 6238) services. Delegates code generation to an
/// <see cref="IHotpServiceFactory"/> supplied at construction.
/// </summary>
public sealed class TotpServiceFactory : ITotpServiceFactory
{
    private readonly IHotpServiceFactory _hotpServiceFactory;

    /// <summary>
    /// Initializes a new instance of the <see cref="TotpServiceFactory"/> class.
    /// </summary>
    /// <param name="hotpServiceFactory">Factory used to create the HOTP services backing the TOTP generator.</param>
    /// <exception cref="ArgumentNullException"><paramref name="hotpServiceFactory"/> is <c>null</c>.</exception>
    public TotpServiceFactory(IHotpServiceFactory hotpServiceFactory)
    {
        _hotpServiceFactory = hotpServiceFactory ?? throw new ArgumentNullException(nameof(hotpServiceFactory));
    }

    /// <inheritdoc />
    public ITotpService CreateTotpService(byte[] secret, int digits = 6, int periodSeconds = 30, OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
        => new TotpService(_hotpServiceFactory, secret, digits, periodSeconds, algorithm);
}
