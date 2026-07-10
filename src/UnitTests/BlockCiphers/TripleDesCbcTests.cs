using Enigma.Cryptography.BlockCiphers;
using Org.BouncyCastle.Crypto.Parameters;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using UnitTests.Infrastructure;
using Xunit;

namespace UnitTests.BlockCiphers;

public class TripleDesCbcTests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Encrypt_KnownVector_MatchesExpected(byte[] key, byte[] iv, byte[] data, byte[] encrypted)
    {
        var engineFactory = new BlockCipherEngineFactory();
        var service = new BlockCipherServiceFactory().CreateCbcService(engineFactory.CreateTripleDesEngine);
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        
        using var msInput = new MemoryStream(data);
        using var msOutput = new MemoryStream();

        await service.EncryptAsync(msInput, msOutput, parameters, cancellationToken: TestContext.Current.CancellationToken);
        
        Assert.Equal(encrypted, msOutput.ToArray());
    }
    
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Decrypt_KnownVector_MatchesExpected(byte[] key, byte[] iv, byte[] data, byte[] encrypted)
    {
        var engineFactory = new BlockCipherEngineFactory();
        var service = new BlockCipherServiceFactory().CreateCbcService(engineFactory.CreateTripleDesEngine);
        var parameters = new ParametersWithIV(new KeyParameter(key), iv);
        
        using var msInput = new MemoryStream(encrypted);
        using var msOutput = new MemoryStream();

        await service.DecryptAsync(msInput, msOutput, parameters, cancellationToken: TestContext.Current.CancellationToken);
        
        Assert.Equal(data, msOutput.ToArray()); 
    }
    
    public static IEnumerable<object[]> GetCsvValues() =>
        CsvData.Rows("BlockCiphers", "tripledes-cbc.csv")
            .Select(v => new object[]
            {
                CsvData.Hex(v[0]), // key
                CsvData.Hex(v[1]), // iv
                CsvData.Hex(v[2]), // data
                CsvData.Hex(v[3]) // encrypted
            });
}