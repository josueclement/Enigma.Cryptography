using Enigma.Cryptography.Hmac;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using UnitTests.Infrastructure;
using Xunit;

namespace UnitTests.Hmac;

public class HmacSha256Tests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Compute_KnownVector_MatchesExpected(byte[] key, byte[] data, byte[] expectedHmac)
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
        return CsvData.Rows("Hmac", "hmac-sha256.csv")
            .Select(v => new object[]
            {
                CsvData.Hex(v[0]), // key
                CsvData.Hex(v[1]), // data
                CsvData.Hex(v[2])  // expected hmac
            });
    }
}
