using System;
using Org.BouncyCastle.Utilities.Encoders;

namespace Enigma.Cryptography.DataEncoding;

/// <summary>
/// Provides methods for encoding and decoding data using hexadecimal representation.
/// </summary>
public sealed class HexService : IEncodingService
{
    /// <inheritdoc />
    public string Encode(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        return Hex.ToHexString(data);
    }

    /// <inheritdoc />
    public byte[] Decode(string data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        return Hex.Decode(data);
    }
}
