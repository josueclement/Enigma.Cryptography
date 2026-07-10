using System;
using Enigma.Cryptography.DataEncoding;

namespace Enigma.Cryptography.Cli.Io;

/// <summary>
/// The text encodings the CLI uses to render binary payloads on standard output and to decode
/// inline encoded arguments. Raw bytes are only ever written to an <c>--out</c> file.
/// </summary>
public enum OutputEncodingType
{
    /// <summary>Lower-case hexadecimal (the default for digests, MACs, and keys).</summary>
    Hex,

    /// <summary>Standard Base64 (RFC 4648).</summary>
    Base64,

    /// <summary>Base32 (RFC 4648).</summary>
    Base32
}

/// <summary>
/// Maps encoding tokens (as accepted on the command line) to <see cref="OutputEncodingType"/>
/// and to the library's <see cref="IEncodingService"/> implementations. Token parsing uses a
/// defensive default arm so an unrecognised value becomes a clean usage error.
/// </summary>
public static class OutputEncodingParser
{
    /// <summary>The tokens accepted by encoding options, for <c>AcceptOnlyFromAmong</c> wiring.</summary>
    public static readonly string[] Tokens = ["hex", "base64", "base32"];

    /// <summary>Parses a command-line token into an <see cref="OutputEncodingType"/>.</summary>
    /// <param name="token">One of <see cref="Tokens"/>.</param>
    /// <returns>The matching encoding.</returns>
    /// <exception cref="UsageException">The token is not recognised.</exception>
    public static OutputEncodingType Parse(string token) =>
        token switch
        {
            "hex" => OutputEncodingType.Hex,
            "base64" => OutputEncodingType.Base64,
            "base32" => OutputEncodingType.Base32,
            _ => throw new UsageException($"Unknown encoding '{token}'. Expected hex, base64, or base32.")
        };

    /// <summary>Creates the library encoding service for the given encoding.</summary>
    /// <param name="encoding">The encoding to realise.</param>
    /// <returns>A fresh <see cref="IEncodingService"/>.</returns>
    public static IEncodingService CreateService(OutputEncodingType encoding) =>
        encoding switch
        {
            OutputEncodingType.Hex => new HexService(),
            OutputEncodingType.Base64 => new Base64Service(),
            OutputEncodingType.Base32 => new Base32Service(),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "Unsupported output encoding.")
        };
}
