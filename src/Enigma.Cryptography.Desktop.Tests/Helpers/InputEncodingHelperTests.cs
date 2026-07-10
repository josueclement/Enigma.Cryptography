using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Extensions;
using Xunit;

namespace Enigma.Cryptography.Desktop.Tests.Helpers;

public class InputEncodingHelperTests
{
    [Fact]
    public void Labels_AreUtf8HexBase64_InOrder()
    {
        Assert.Equal(new[] { "UTF-8", "Hex", "Base64" }, InputEncodingHelper.Labels);
    }

    [Theory]
    [InlineData(0, TextEncodingFormat.Utf8)]
    [InlineData(1, TextEncodingFormat.Hex)]
    [InlineData(2, TextEncodingFormat.Base64)]
    [InlineData(3, TextEncodingFormat.Utf8)]   // out of range falls back to UTF-8
    [InlineData(-1, TextEncodingFormat.Utf8)]  // out of range falls back to UTF-8
    public void FromIndex_MapsIndexToFormat(int index, TextEncodingFormat expected)
    {
        Assert.Equal(expected, InputEncodingHelper.FromIndex(index));
    }

    [Fact]
    public void Decode_Hex_MatchesUtf8Bytes()
    {
        var expected = "Hello".GetUtf8Bytes();

        Assert.Equal(expected, InputEncodingHelper.Decode("48656c6c6f", TextEncodingFormat.Hex));
        Assert.Equal("48656c6c6f", InputEncodingHelper.Encode(expected, TextEncodingFormat.Hex));
    }

    [Theory]
    [InlineData(TextEncodingFormat.Hex)]
    [InlineData(TextEncodingFormat.Base64)]
    public void EncodeDecode_BinaryRoundTrips(TextEncodingFormat format)
    {
        byte[] original = [0x00, 0x01, 0x10, 0x7f, 0x80, 0xff, 0x42];

        var text = InputEncodingHelper.Encode(original, format);
        Assert.Equal(original, InputEncodingHelper.Decode(text, format));
    }

    [Fact]
    public void EncodeDecode_Utf8_RoundTripsText()
    {
        const string text = "Hello, world! Cafe latte";

        var bytes = InputEncodingHelper.Decode(text, TextEncodingFormat.Utf8);
        Assert.Equal(text, InputEncodingHelper.Encode(bytes, TextEncodingFormat.Utf8));
    }

    [Fact]
    public void Decode_NullText_ReturnsEmptyArray()
    {
        Assert.Empty(InputEncodingHelper.Decode(null, TextEncodingFormat.Utf8));
    }
}
