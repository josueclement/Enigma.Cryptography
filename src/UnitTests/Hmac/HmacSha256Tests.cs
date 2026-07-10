using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Hmac;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests.Hmac;

public class HmacSha256Tests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task CsvTest(byte[] key, byte[] data, byte[] expectedHmac)
    {
        var service = new HmacServiceFactory().CreateHmacSha256Service(key);

        // Synchronous path
        var syncHmac = service.ComputeHmac(data);
        Assert.Equal(expectedHmac, syncHmac);

        // Asynchronous streaming path
        using var input = new MemoryStream(data);
        var asyncHmac = await service.ComputeHmacAsync(input, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(expectedHmac, asyncHmac);

        // Sync and async paths agree
        Assert.Equal(syncHmac, asyncHmac);
    }

    public static IEnumerable<object[]> GetCsvValues()
    {
        var hex = new HexService();

        return File.ReadAllLines(Path.Combine("Hmac", "hmac-sha256.csv"))
            .Skip(1)
            .Select(line =>
            {
                var values = line.Split(',');
                return new object[]
                {
                    hex.Decode(values[0]), // key
                    hex.Decode(values[1]), // data
                    hex.Decode(values[2])  // expected hmac
                };
            });
    }
}
