using Enigma.Cryptography.Hmac;
using Org.BouncyCastle.Utilities;
using System;
using System.Globalization;
using System.Text;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Provides HMAC-based One-Time Password (HOTP) generation and verification per RFC 4226.
/// </summary>
/// <remarks>
/// The secret is caller-owned: it is handed to the underlying HMAC service as-is and is never
/// cleared. The caller is responsible for clearing sensitive key material when it is no longer
/// needed. Instances are safe to reuse across sequential calls.
/// </remarks>
public sealed class HotpService : IHotpService
{
    private const int MinDigits = 4;
    private const int MaxDigits = 9;

    private readonly IHmacService _hmac;
    private readonly int _digits;
    private readonly int _modulo;

    /// <summary>
    /// Initializes a new instance of the <see cref="HotpService"/> class.
    /// </summary>
    /// <param name="hmacServiceFactory">Factory used to create the underlying HMAC service.</param>
    /// <param name="secret">The shared secret. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="digits">The number of digits in the generated code. Must be between 4 and 9. Default is 6.</param>
    /// <param name="algorithm">The HMAC hash algorithm. Default is <see cref="OtpHashAlgorithm.Sha1"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="hmacServiceFactory"/> or <paramref name="secret"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="digits"/> is outside the range 4–9.</exception>
    /// <exception cref="ArgumentException"><paramref name="algorithm"/> is not a defined value.</exception>
    public HotpService(
        IHmacServiceFactory hmacServiceFactory,
        byte[] secret,
        int digits = 6,
        OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
    {
        if (hmacServiceFactory is null) throw new ArgumentNullException(nameof(hmacServiceFactory));
        if (secret is null) throw new ArgumentNullException(nameof(secret));
        if (digits < MinDigits || digits > MaxDigits)
            throw new ArgumentOutOfRangeException(nameof(digits), digits,
                $"Digits must be between {MinDigits} and {MaxDigits}.");

        _digits = digits;
        _modulo = Pow10(digits);
        _hmac = algorithm switch
        {
            OtpHashAlgorithm.Sha1 => hmacServiceFactory.CreateHmacSha1Service(secret),
            OtpHashAlgorithm.Sha256 => hmacServiceFactory.CreateHmacSha256Service(secret),
            OtpHashAlgorithm.Sha512 => hmacServiceFactory.CreateHmacSha512Service(secret),
            _ => throw new ArgumentException($"Unsupported OTP hash algorithm: {algorithm}.", nameof(algorithm))
        };
    }

    /// <inheritdoc />
    public string Generate(long counter)
    {
        var counterBytes = new byte[8];
        var value = counter;
        for (var i = 7; i >= 0; i--)
        {
            counterBytes[i] = (byte)(value & 0xff);
            value >>= 8;
        }

        var hmac = _hmac.ComputeHmac(counterBytes);

        // RFC 4226 §5.3 dynamic truncation.
        var offset = hmac[hmac.Length - 1] & 0x0f;
        var binary =
            ((hmac[offset] & 0x7f) << 24)
            | ((hmac[offset + 1] & 0xff) << 16)
            | ((hmac[offset + 2] & 0xff) << 8)
            | (hmac[offset + 3] & 0xff);

        var otp = binary % _modulo;
        return otp.ToString(CultureInfo.InvariantCulture).PadLeft(_digits, '0');
    }

    /// <inheritdoc />
    public bool Verify(string code, long counter, int window = 0)
        => Verify(code, counter, window, out _);

    /// <inheritdoc />
    public bool Verify(string code, long counter, int window, out long matchedCounter)
    {
        if (code is null) throw new ArgumentNullException(nameof(code));
        if (window < 0)
            throw new ArgumentOutOfRangeException(nameof(window), window, "Window must be non-negative.");

        matchedCounter = -1;
        var matched = false;

        // Check the whole window without early exit to keep verification time independent of where
        // (or whether) a match occurs.
        for (var i = 0; i <= window; i++)
        {
            var current = counter + i;
            var candidate = Generate(current);
            if (ConstantTimeEquals(candidate, code))
            {
                matched = true;
                matchedCounter = current;
            }
        }

        return matched;
    }

    private static bool ConstantTimeEquals(string a, string b)
        => Arrays.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static int Pow10(int exponent)
    {
        var result = 1;
        for (var i = 0; i < exponent; i++)
            result *= 10;
        return result;
    }
}
