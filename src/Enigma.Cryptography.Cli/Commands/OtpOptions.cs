using System.CommandLine;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.Otp;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// Shared building blocks for the OTP command group (<c>hotp</c>, <c>totp</c>): factory methods for
/// the options common to the HOTP/TOTP subcommands (the shared secret and its encoding, the digit
/// count, and the hash algorithm) plus the secret-decoding, digit validation, and algorithm
/// token↔enum mapping helpers. Options cannot be shared as single instances across commands — each
/// command reads values from its own option objects — so these are factories that return a fresh
/// option per call, mirroring the token→value switch idiom used elsewhere in the CLI.
/// </summary>
internal static class OtpOptions
{
    private const int MinDigits = 4;
    private const int MaxDigits = 9;

    /// <summary>The <c>--algo</c> tokens accepted by the HOTP/TOTP commands.</summary>
    internal static readonly string[] Algorithms = ["sha1", "sha256", "sha512"];

    /// <summary>Builds the required <c>--secret</c> option (value decoded per <c>--secret-encoding</c>).</summary>
    internal static Option<string> Secret() => new("--secret", "-s")
    {
        Description = "Shared secret, encoded per --secret-encoding.",
        Required = true
    };

    /// <summary>Builds the <c>--secret-encoding</c> option (default base32, the authenticator convention).</summary>
    internal static Option<string> SecretEncoding()
    {
        Option<string> option = new("--secret-encoding")
        {
            Description = "Encoding of --secret: hex, base64, or base32 (default base32).",
            DefaultValueFactory = _ => "base32"
        };
        option.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);
        return option;
    }

    /// <summary>Builds the <c>--digits</c> option (4–9, default 6).</summary>
    internal static Option<int> Digits() => new("--digits", "-d")
    {
        Description = "Number of digits in the code: 4 to 9 (default 6).",
        DefaultValueFactory = _ => 6
    };

    /// <summary>Builds the <c>--algo</c> option (default sha1).</summary>
    internal static Option<string> Algorithm()
    {
        Option<string> option = new("--algo", "-a")
        {
            Description = "HMAC hash algorithm: sha1, sha256, or sha512 (default sha1).",
            DefaultValueFactory = _ => "sha1"
        };
        option.AcceptOnlyFromAmong(Algorithms);
        return option;
    }

    /// <summary>Decodes the shared secret and rejects an empty result.</summary>
    /// <param name="value">The <c>--secret</c> value.</param>
    /// <param name="encodingToken">The <c>--secret-encoding</c> token.</param>
    /// <returns>The decoded secret bytes.</returns>
    /// <exception cref="UsageException">The encoding is unknown or the decoded secret is empty.</exception>
    internal static byte[] DecodeSecret(string value, string encodingToken)
    {
        OutputEncodingType encoding = OutputEncodingParser.Parse(encodingToken);
        byte[] secret = InputResolver.FromEncoded(value, encoding);
        if (secret.Length == 0)
            throw new UsageException("--secret must not be empty.");

        return secret;
    }

    /// <summary>Validates that the digit count is within the library's supported range.</summary>
    /// <param name="digits">The requested digit count.</param>
    /// <exception cref="UsageException"><paramref name="digits"/> is outside 4–9.</exception>
    internal static void ValidateDigits(int digits)
    {
        if (digits < MinDigits || digits > MaxDigits)
            throw new UsageException($"--digits must be between {MinDigits} and {MaxDigits}.");
    }

    /// <summary>Maps an <c>--algo</c> token to the library enum.</summary>
    internal static OtpHashAlgorithm MapAlgorithm(string token) => token switch
    {
        "sha1" => OtpHashAlgorithm.Sha1,
        "sha256" => OtpHashAlgorithm.Sha256,
        "sha512" => OtpHashAlgorithm.Sha512,
        _ => throw new UsageException($"Unknown algorithm '{token}'.")
    };

    /// <summary>Maps a library algorithm enum back to its command-line token (for <c>otp parse</c> output).</summary>
    internal static string AlgorithmToken(OtpHashAlgorithm algorithm) => algorithm switch
    {
        OtpHashAlgorithm.Sha256 => "sha256",
        OtpHashAlgorithm.Sha512 => "sha512",
        _ => "sha1"
    };
}
