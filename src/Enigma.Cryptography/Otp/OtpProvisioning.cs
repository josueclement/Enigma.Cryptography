using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Utils;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Stateless helpers for TOTP provisioning: generating shared secrets and building/parsing
/// <c>otpauth://totp/</c> URIs in the Key URI Format used by authenticator apps. QR-code image
/// generation is intentionally out of scope (it would require an external dependency).
/// </summary>
public static class OtpProvisioning
{
    private const int MinSecretSize = 16;
    private const int MinDigits = 4;
    private const int MaxDigits = 9;
    private const string Scheme = "otpauth://";
    private const string TotpType = "totp";

    private static readonly Base32Service Base32 = new();

    /// <summary>
    /// Generates a cryptographically random shared secret suitable for TOTP/HOTP enrollment.
    /// </summary>
    /// <param name="size">The secret length in bytes. Must be at least 16. Default is 20 (160-bit).</param>
    /// <returns>The generated secret. The caller owns the array and is responsible for clearing it when done.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="size"/> is less than 16.</exception>
    public static byte[] GenerateSecret(int size = 20)
    {
        if (size < MinSecretSize)
            throw new ArgumentOutOfRangeException(nameof(size), size,
                $"Secret size must be at least {MinSecretSize} bytes.");

        return RandomUtils.GenerateRandomBytes(size);
    }

    /// <summary>
    /// Builds an <c>otpauth://totp/</c> provisioning URI for the given account and secret.
    /// </summary>
    /// <param name="issuer">
    /// The issuer (service or organization). May be <c>null</c> or empty to omit it, but supplying
    /// it is strongly recommended for correct display in authenticator apps.
    /// </param>
    /// <param name="accountName">The account name (typically a username or email). Required.</param>
    /// <param name="secret">The shared secret. Encoded as unpadded Base32 in the URI (authenticator-app convention).</param>
    /// <param name="digits">The number of digits in generated codes. Must be between 4 and 9. Default is 6.</param>
    /// <param name="periodSeconds">The time step in seconds. Must be greater than zero. Default is 30.</param>
    /// <param name="algorithm">The HMAC hash algorithm. Default is <see cref="OtpHashAlgorithm.Sha1"/>.</param>
    /// <returns>The provisioning URI.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="secret"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="accountName"/> is <c>null</c> or blank, or <paramref name="algorithm"/> is not a defined value.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="digits"/> is outside the range 4–9, or <paramref name="periodSeconds"/> is not positive.</exception>
    public static string BuildUri(
        string issuer,
        string accountName,
        byte[] secret,
        int digits = 6,
        int periodSeconds = 30,
        OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
    {
        if (secret is null) throw new ArgumentNullException(nameof(secret));
        if (string.IsNullOrWhiteSpace(accountName))
            throw new ArgumentException("Account name must not be null or blank.", nameof(accountName));
        if (digits < MinDigits || digits > MaxDigits)
            throw new ArgumentOutOfRangeException(nameof(digits), digits,
                $"Digits must be between {MinDigits} and {MaxDigits}.");
        if (periodSeconds <= 0)
            throw new ArgumentOutOfRangeException(nameof(periodSeconds), periodSeconds,
                "Period must be greater than zero.");

        var algorithmName = AlgorithmToString(algorithm);
        var hasIssuer = !string.IsNullOrEmpty(issuer);
        // Base32 secret is [A-Z2-7] only, so it needs no URI escaping; padding is stripped.
        var encodedSecret = Base32.Encode(secret).TrimEnd('=');

        var sb = new StringBuilder(Scheme).Append(TotpType).Append('/');
        if (hasIssuer)
            sb.Append(Uri.EscapeDataString(issuer)).Append(':');
        sb.Append(Uri.EscapeDataString(accountName));

        sb.Append("?secret=").Append(encodedSecret);
        if (hasIssuer)
            sb.Append("&issuer=").Append(Uri.EscapeDataString(issuer));
        sb.Append("&algorithm=").Append(algorithmName);
        sb.Append("&digits=").Append(digits.ToString(CultureInfo.InvariantCulture));
        sb.Append("&period=").Append(periodSeconds.ToString(CultureInfo.InvariantCulture));

        return sb.ToString();
    }

    /// <summary>
    /// Parses an <c>otpauth://totp/</c> provisioning URI into its parameters. Absent optional
    /// parameters fall back to their defaults (algorithm SHA1, 6 digits, 30-second period). The
    /// issuer is taken from the <c>issuer</c> query parameter when present, otherwise from the label
    /// prefix.
    /// </summary>
    /// <param name="uri">The provisioning URI.</param>
    /// <returns>The parsed parameters.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">
    /// The URI is not a well-formed <c>otpauth://totp/</c> URI, has no secret, or carries an
    /// unrecognized algorithm or non-numeric digits/period.
    /// </exception>
    public static OtpAuthParameters ParseUri(string uri)
    {
        if (uri is null) throw new ArgumentNullException(nameof(uri));
        if (!uri.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
            throw new FormatException($"URI must start with '{Scheme}'.");

        var rest = uri.Substring(Scheme.Length);
        var slashIndex = rest.IndexOf('/');
        if (slashIndex < 0)
            throw new FormatException("URI is missing the type/label separator.");

        var type = rest.Substring(0, slashIndex);
        if (!type.Equals(TotpType, StringComparison.OrdinalIgnoreCase))
            throw new FormatException($"Unsupported otpauth type '{type}'; only '{TotpType}' is supported.");

        var afterType = rest.Substring(slashIndex + 1);
        var queryIndex = afterType.IndexOf('?');
        var labelPart = queryIndex < 0 ? afterType : afterType.Substring(0, queryIndex);
        var queryPart = queryIndex < 0 ? string.Empty : afterType.Substring(queryIndex + 1);

        var query = ParseQuery(queryPart);

        if (!query.TryGetValue("secret", out var encodedSecret) || string.IsNullOrEmpty(encodedSecret))
            throw new FormatException("URI is missing the required 'secret' parameter.");

        byte[] secret;
        try
        {
            secret = Base32.Decode(encodedSecret);
        }
        catch (FormatException ex)
        {
            throw new FormatException("The 'secret' parameter is not valid Base32.", ex);
        }

        var (labelIssuer, accountName) = SplitLabel(Uri.UnescapeDataString(labelPart));
        var issuer = query.TryGetValue("issuer", out var issuerParam) && !string.IsNullOrEmpty(issuerParam)
            ? issuerParam
            : labelIssuer;

        var algorithm = query.TryGetValue("algorithm", out var algorithmName)
            ? AlgorithmFromString(algorithmName)
            : OtpHashAlgorithm.Sha1;
        var digits = ParseIntParam(query, "digits", 6);
        var period = ParseIntParam(query, "period", 30);

        return new OtpAuthParameters(issuer, accountName, secret, digits, period, algorithm);
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in query.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0) continue;
            var key = Uri.UnescapeDataString(pair.Substring(0, eq));
            var value = Uri.UnescapeDataString(pair.Substring(eq + 1));
            result[key] = value;
        }
        return result;
    }

    private static (string? Issuer, string AccountName) SplitLabel(string label)
    {
        var colon = label.IndexOf(':');
        if (colon < 0)
            return (null, label);
        return (label.Substring(0, colon), label.Substring(colon + 1));
    }

    private static int ParseIntParam(IReadOnlyDictionary<string, string> query, string name, int defaultValue)
    {
        if (!query.TryGetValue(name, out var raw))
            return defaultValue;
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
            throw new FormatException($"The '{name}' parameter is not a valid integer: '{raw}'.");
        return value;
    }

    private static string AlgorithmToString(OtpHashAlgorithm algorithm)
        => algorithm switch
        {
            OtpHashAlgorithm.Sha1 => "SHA1",
            OtpHashAlgorithm.Sha256 => "SHA256",
            OtpHashAlgorithm.Sha512 => "SHA512",
            _ => throw new ArgumentException($"Unsupported OTP hash algorithm: {algorithm}.", nameof(algorithm))
        };

    private static OtpHashAlgorithm AlgorithmFromString(string algorithm)
    {
        if (algorithm.Equals("SHA1", StringComparison.OrdinalIgnoreCase)) return OtpHashAlgorithm.Sha1;
        if (algorithm.Equals("SHA256", StringComparison.OrdinalIgnoreCase)) return OtpHashAlgorithm.Sha256;
        if (algorithm.Equals("SHA512", StringComparison.OrdinalIgnoreCase)) return OtpHashAlgorithm.Sha512;
        throw new FormatException($"Unrecognized otpauth algorithm '{algorithm}'.");
    }
}
