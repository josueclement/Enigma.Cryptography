using System;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Provides time-based One-Time Password (TOTP) generation and verification per RFC 6238, composed
/// on top of an <see cref="IHotpService"/> by mapping time to an HOTP counter.
/// </summary>
/// <remarks>
/// The secret is caller-owned: it is handed to the underlying HOTP/HMAC service as-is and is never
/// cleared. The caller is responsible for clearing sensitive key material when it is no longer
/// needed. Instances are safe to reuse across sequential calls.
/// </remarks>
public sealed class TotpService : ITotpService
{
    private readonly IHotpService _hotp;
    private readonly int _periodSeconds;

    /// <summary>
    /// Initializes a new instance of the <see cref="TotpService"/> class.
    /// </summary>
    /// <param name="hotpServiceFactory">Factory used to create the underlying HOTP service.</param>
    /// <param name="secret">The shared secret. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="digits">The number of digits in the generated code. Must be between 4 and 9. Default is 6.</param>
    /// <param name="periodSeconds">The time step in seconds. Must be greater than zero. Default is 30.</param>
    /// <param name="algorithm">The HMAC hash algorithm. Default is <see cref="OtpHashAlgorithm.Sha1"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="hotpServiceFactory"/> or <paramref name="secret"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="digits"/> is outside the range 4–9, or <paramref name="periodSeconds"/> is not positive.</exception>
    /// <exception cref="ArgumentException"><paramref name="algorithm"/> is not a defined value.</exception>
    public TotpService(
        IHotpServiceFactory hotpServiceFactory,
        byte[] secret,
        int digits = 6,
        int periodSeconds = 30,
        OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
    {
        if (hotpServiceFactory is null) throw new ArgumentNullException(nameof(hotpServiceFactory));
        if (periodSeconds <= 0)
            throw new ArgumentOutOfRangeException(nameof(periodSeconds), periodSeconds,
                "Period must be greater than zero.");

        _periodSeconds = periodSeconds;
        // The HOTP service validates the secret, digit count, and algorithm.
        _hotp = hotpServiceFactory.CreateHotpService(secret, digits, algorithm);
    }

    /// <inheritdoc />
    public string Generate(DateTimeOffset? timestamp = null)
        => _hotp.Generate(GetTimeStep(timestamp));

    /// <inheritdoc />
    public bool Verify(string code, int window = 1, DateTimeOffset? timestamp = null)
        => Verify(code, window, out _, timestamp);

    /// <inheritdoc />
    public bool Verify(string code, int window, out long matchedStep, DateTimeOffset? timestamp = null)
    {
        if (code is null) throw new ArgumentNullException(nameof(code));
        if (window < 0)
            throw new ArgumentOutOfRangeException(nameof(window), window, "Window must be non-negative.");

        var step = GetTimeStep(timestamp);

        // Map the symmetric window [step - window, step + window] onto HOTP's forward-only window,
        // which checks the whole range without early exit to keep verification time constant.
        return _hotp.Verify(code, step - window, window * 2, out matchedStep);
    }

    /// <inheritdoc />
    public int GetRemainingSeconds(DateTimeOffset? timestamp = null)
    {
        var elapsed = GetUnixSeconds(timestamp) % _periodSeconds;
        return (int)(_periodSeconds - elapsed);
    }

    private long GetTimeStep(DateTimeOffset? timestamp)
        => GetUnixSeconds(timestamp) / _periodSeconds;

    private static long GetUnixSeconds(DateTimeOffset? timestamp)
        => (timestamp ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
}
