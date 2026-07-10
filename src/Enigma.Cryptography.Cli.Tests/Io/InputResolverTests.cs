using System.IO;
using System.Text;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Xunit;

namespace Enigma.Cryptography.Cli.Tests.Io;

public class InputResolverTests
{
    [Fact]
    public void FromText_ReturnsUtf8Bytes()
    {
        Assert.Equal(Encoding.UTF8.GetBytes("abc"), InputResolver.FromText("abc"));
    }

    [Theory]
    [InlineData(OutputEncodingType.Hex)]
    [InlineData(OutputEncodingType.Base64)]
    [InlineData(OutputEncodingType.Base32)]
    public void FromEncoded_RoundTrips(OutputEncodingType encoding)
    {
        var original = new byte[] { 0, 1, 2, 3, 4, 5, 200, 250, 255 };
        var encoded = OutputEncodingParser.CreateService(encoding).Encode(original);

        Assert.Equal(original, InputResolver.FromEncoded(encoded, encoding));
    }

    [Fact]
    public async Task ResolveAsync_FilePresent_FileWinsOverInline()
    {
        var fileContent = new byte[] { 10, 20, 30, 40 };
        var inline = new byte[] { 99, 98, 97 };
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        try
        {
            await File.WriteAllBytesAsync(path, fileContent, TestContext.Current.CancellationToken);

            var result = await InputResolver.ResolveAsync(path, inline, TestContext.Current.CancellationToken);

            Assert.Equal(fileContent, result);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("-")]
    public async Task ResolveAsync_NoFile_ReturnsInline(string? filePath)
    {
        var inline = new byte[] { 7, 8, 9 };

        var result = await InputResolver.ResolveAsync(filePath, inline, TestContext.Current.CancellationToken);

        Assert.Equal(inline, result);
    }
}
