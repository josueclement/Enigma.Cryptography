using Enigma.Cryptography.Extensions;
using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests.Extensions;

public class StreamExtensionsLengthValueTests
{
    [Fact]
    public void WriteThenRead_LengthValue_RoundTrips()
    {
        using var output = new MemoryStream();
        output.WriteLengthValue([0, 1, 254, 255]);

        using var input = new MemoryStream(output.ToArray());
        var result = input.ReadLengthValue();
        Assert.Equal([0, 1, 254, 255], result);
    }

    [Fact]
    public async Task WriteThenReadAsync_LengthValue_RoundTrips()
    {
        using var output = new MemoryStream();
        await output.WriteLengthValueAsync([0, 1, 254, 255], TestContext.Current.CancellationToken);

        using var input = new MemoryStream(output.ToArray());
        var result = await input.ReadLengthValueAsync(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal([0, 1, 254, 255], result);
    }
}
