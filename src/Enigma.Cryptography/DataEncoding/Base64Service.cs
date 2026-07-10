using System;
using Org.BouncyCastle.Utilities.Encoders;

namespace Enigma.Cryptography.DataEncoding;

/// <summary>
/// Provides methods for encoding and decoding data using the Base64 algorithm.
/// </summary>
public sealed class Base64Service : IEncodingService
{
    /// <inheritdoc />
    public string Encode(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        return Base64.ToBase64String(data);
    }

    /// <inheritdoc />
    public byte[] Decode(string data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));
        return Base64.Decode(data);
    }
}
