using System;
using Enigma.Cryptography.Extensions;

namespace Enigma.Cryptography.Desktop.Helpers;

/// <summary>
/// The textual representation used when a page reads bytes from, or writes bytes to, a text box.
/// </summary>
public enum TextEncodingFormat
{
    Utf8,
    Hex,
    Base64
}

/// <summary>
/// Converts between text-box strings and <see cref="byte"/> arrays for the small-data crypto pages,
/// delegating to the library's <see cref="EncodingExtensions"/>. Callers surface a dropdown bound to
/// <see cref="Labels"/> and translate the selected index through <see cref="FromIndex"/>.
/// </summary>
public static class InputEncodingHelper
{
    /// <summary>Display labels for a selector, ordered to match <see cref="FromIndex"/>.</summary>
    public static string[] Labels { get; } = ["UTF-8", "Hex", "Base64"];

    /// <summary>Maps a dropdown index (see <see cref="Labels"/>) to a <see cref="TextEncodingFormat"/>.</summary>
    public static TextEncodingFormat FromIndex(int index) => index switch
    {
        0 => TextEncodingFormat.Utf8,
        1 => TextEncodingFormat.Hex,
        2 => TextEncodingFormat.Base64,
        _ => TextEncodingFormat.Utf8
    };

    /// <summary>Decodes <paramref name="text"/> to bytes using the given <paramref name="format"/>.</summary>
    public static byte[] Decode(string? text, TextEncodingFormat format)
    {
        var value = text ?? "";
        return format switch
        {
            TextEncodingFormat.Utf8 => value.GetUtf8Bytes(),
            TextEncodingFormat.Hex => value.FromHexString(),
            TextEncodingFormat.Base64 => value.FromBase64String(),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, null)
        };
    }

    /// <summary>Encodes <paramref name="data"/> to text using the given <paramref name="format"/>.</summary>
    public static string Encode(byte[] data, TextEncodingFormat format)
        => format switch
        {
            TextEncodingFormat.Utf8 => data.GetUtf8String(),
            TextEncodingFormat.Hex => data.ToHexString(),
            TextEncodingFormat.Base64 => data.ToBase64String(),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, null)
        };
}
