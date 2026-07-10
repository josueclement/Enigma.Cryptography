using Enigma.Cryptography.Cli;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.DataEncoding;
using Xunit;

namespace Enigma.Cryptography.Cli.Tests.Io;

public class OutputEncodingParserTests
{
    [Theory]
    [InlineData("hex", OutputEncodingType.Hex)]
    [InlineData("base64", OutputEncodingType.Base64)]
    [InlineData("base32", OutputEncodingType.Base32)]
    public void Parse_KnownToken_MapsToEncoding(string token, OutputEncodingType expected)
    {
        Assert.Equal(expected, OutputEncodingParser.Parse(token));
    }

    [Fact]
    public void Parse_UnknownToken_Throws()
    {
        Assert.Throws<UsageException>(() => OutputEncodingParser.Parse("nope"));
    }

    [Fact]
    public void CreateService_Hex_ReturnsHexService()
    {
        Assert.IsType<HexService>(OutputEncodingParser.CreateService(OutputEncodingType.Hex));
    }

    [Fact]
    public void CreateService_Base64_ReturnsBase64Service()
    {
        Assert.IsType<Base64Service>(OutputEncodingParser.CreateService(OutputEncodingType.Base64));
    }

    [Fact]
    public void CreateService_Base32_ReturnsBase32Service()
    {
        Assert.IsType<Base32Service>(OutputEncodingParser.CreateService(OutputEncodingType.Base32));
    }

    [Fact]
    public void Tokens_MatchesExpected()
    {
        Assert.Equal(new[] { "hex", "base64", "base32" }, OutputEncodingParser.Tokens);
    }
}
