using System;
using System.IO;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Xunit;

namespace Enigma.Cryptography.Cli.Tests.Io;

[Collection("ConsoleSerial")]
public class OutputWriterTests
{
    [Fact]
    public async Task WriteAsync_ToFile_WritesRawBytes()
    {
        var data = new byte[] { 1, 2, 3, 250, 255 };
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        try
        {
            await OutputWriter.WriteAsync(data, path, OutputEncodingType.Hex, TestContext.Current.CancellationToken);

            var written = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
            Assert.Equal(data, written);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(OutputEncodingType.Hex)]
    [InlineData(OutputEncodingType.Base64)]
    [InlineData(OutputEncodingType.Base32)]
    public async Task WriteAsync_NoFile_WritesEncodedLineToStdout(OutputEncodingType encoding)
    {
        var data = new byte[] { 10, 20, 30, 40, 50 };
        var expected = OutputEncodingParser.CreateService(encoding).Encode(data);

        var original = Console.Out;
        using var capture = new StringWriter();
        try
        {
            Console.SetOut(capture);

            await OutputWriter.WriteAsync(data, null, encoding, TestContext.Current.CancellationToken);
        }
        finally
        {
            Console.SetOut(original);
        }

        Assert.Equal(expected, capture.ToString().Trim());
    }
}
