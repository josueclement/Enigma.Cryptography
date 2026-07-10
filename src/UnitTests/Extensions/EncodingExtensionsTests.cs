using System.Text;
using Enigma.Cryptography.Extensions;
using Xunit;

namespace UnitTests.Extensions;

public class EncodingExtensionsTests
{
    // --- Default-encoding contract (the CODE-REVIEW-001 PHASE02 fix) -------------------------
    // The no-argument overloads must default to UTF-8, NOT Encoding.Default. Encoding.Default
    // resolves to UTF-8 on modern .NET but to the system ANSI code page on netstandard2.0/.NET
    // Framework, so a platform-default would make the same call produce different bytes across
    // target frameworks. The euro sign distinguishes the two: 3 bytes (E2 82 AC) in UTF-8 vs a
    // single byte (0x80) in Windows-1252 ANSI.

    [Fact]
    public void GetBytes_NoEncoding_UsesUtf8()
    {
        const string s = "€"; // €
        var bytes = s.GetBytes();
        Assert.Equal(Encoding.UTF8.GetBytes(s), bytes);
        Assert.Equal(3, bytes.Length);
    }

    [Fact]
    public void GetBytes_NoEncoding_MatchesExplicitUtf8Overload()
    {
        const string s = "Héllo, € world";
        Assert.Equal(s.GetUtf8Bytes(), s.GetBytes());
    }

    [Fact]
    public void GetString_NoEncoding_UsesUtf8()
    {
        var bytes = Encoding.UTF8.GetBytes("Héllo, € world");
        Assert.Equal(Encoding.UTF8.GetString(bytes), bytes.GetString());
    }

    [Fact]
    public void GetString_NoEncoding_MatchesExplicitUtf8Overload()
    {
        var bytes = new byte[] { 0xE2, 0x82, 0xAC }; // € in UTF-8
        Assert.Equal(bytes.GetUtf8String(), bytes.GetString());
    }

    [Fact]
    public void RoundTrip_NoEncoding_IsLossless()
    {
        const string s = "The quick brown föx — €£¥";
        Assert.Equal(s, s.GetBytes().GetString());
    }

    // --- Explicit encoding is honored -------------------------------------------------------

    [Fact]
    public void GetBytes_WithEncoding_UsesProvidedEncoding()
    {
        const string s = "abc";
        Assert.Equal(Encoding.ASCII.GetBytes(s), s.GetBytes(Encoding.ASCII));
    }

    [Fact]
    public void GetString_WithEncoding_UsesProvidedEncoding()
    {
        var bytes = new byte[] { 0x61, 0x62, 0x63 };
        Assert.Equal("abc", bytes.GetString(Encoding.ASCII));
    }

    [Fact]
    public void Utf8_Helpers_RoundTrip()
    {
        const string s = "€é utf8";
        Assert.Equal(s, s.GetUtf8Bytes().GetUtf8String());
    }

    [Fact]
    public void Ascii_Helpers_RoundTrip()
    {
        const string s = "plain ascii 123";
        Assert.Equal(s, s.GetAsciiBytes().GetAsciiString());
    }

    // --- Encode/decode helpers (delegate to the DataEncoding services) ----------------------

    [Fact]
    public void Base64_RoundTrip()
    {
        var bytes = Encoding.ASCII.GetBytes("foobar");
        Assert.Equal("Zm9vYmFy", bytes.ToBase64String());
        Assert.Equal(bytes, "Zm9vYmFy".FromBase64String());
    }

    [Fact]
    public void Hex_RoundTrip()
    {
        var bytes = Encoding.ASCII.GetBytes("foobar");
        Assert.Equal("666f6f626172", bytes.ToHexString());
        Assert.Equal(bytes, "666f6f626172".FromHexString());
    }

    [Fact]
    public void Base32_RoundTrip()
    {
        var bytes = Encoding.ASCII.GetBytes("foobar");
        Assert.Equal("MZXW6YTBOI======", bytes.ToBase32String());
        Assert.Equal(bytes, "MZXW6YTBOI======".FromBase32String());
    }
}
