using Enigma.Cryptography.Padding;
using System.Collections.Generic;
using System.Linq;
using UnitTests.Infrastructure;
using Xunit;

namespace UnitTests.Padding;

public class Iso7816PaddingTests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public void Pad_KnownVector_MatchesExpected(byte[] data, byte[] paddedData)
    {
        var service = new PaddingServiceFactory().CreateIso7816Service();
        
        var padded = service.Pad(data, 16);
        
        Assert.Equal(paddedData, padded);
    }
    
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public void Unpad_KnownVector_MatchesExpected(byte[] data, byte[] paddedData)
    {
        var service = new PaddingServiceFactory().CreateIso7816Service();
        
        var unpaddedData = service.Unpad(paddedData, 16);
        
        Assert.Equal(data, unpaddedData);
    }
    
    public static IEnumerable<object[]> GetCsvValues()
    {
        return CsvData.Rows("Padding", "iso7816.csv")
            .Select(v => new object[]
            {
                CsvData.Hex(v[0]), // data
                CsvData.Hex(v[1]), // padded
            });
    }
}