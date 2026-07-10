using Enigma.Cryptography.Hash;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using UnitTests.Infrastructure;
using Xunit;

namespace UnitTests.Hash;

public class Sha256Tests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Hash_KnownVector_MatchesExpected(byte[] data, byte[] expectedHash)
    {
        var service = new HashServiceFactory().CreateSha256Service();
        
        using var input = new MemoryStream(data);
        var hash = await service.HashAsync(input, cancellationToken: TestContext.Current.CancellationToken);
        
        Assert.Equal(expectedHash, hash);
    }
    
    public static IEnumerable<object[]> GetCsvValues()
    {
        return CsvData.Rows("Hash", "sha256.csv")
            .Select(v => new object[]
            {
                CsvData.Hex(v[0]), // data
                CsvData.Hex(v[1]) // expected hash
            });
    }
}