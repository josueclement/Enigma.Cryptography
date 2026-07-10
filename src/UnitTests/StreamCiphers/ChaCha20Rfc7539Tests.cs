using Enigma.Cryptography.StreamCiphers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using UnitTests.Infrastructure;
using Xunit;

namespace UnitTests.StreamCiphers;

public class ChaCha20Rfc7539Tests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Encrypt_KnownVector_MatchesExpected(byte[] key, byte[] nonce, byte[] data, byte[] encrypted)
    {
        var service = new StreamCipherServiceFactory().CreateChaCha7539Service();
        
        using var msInput = new MemoryStream(data);
        using var msOutput = new MemoryStream();

        await service.EncryptAsync(msInput, msOutput, key, nonce, cancellationToken: TestContext.Current.CancellationToken);
        
        Assert.Equal(encrypted, msOutput.ToArray());
    }
    
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public async Task Decrypt_KnownVector_MatchesExpected(byte[] key, byte[] nonce, byte[] data, byte[] encrypted)
    {
        var service = new StreamCipherServiceFactory().CreateChaCha7539Service();
        
        using var msInput = new MemoryStream(encrypted);
        using var msOutput = new MemoryStream();

        await service.DecryptAsync(msInput, msOutput, key, nonce, cancellationToken: TestContext.Current.CancellationToken);
        
        Assert.Equal(data, msOutput.ToArray()); 
    }
    
    public static IEnumerable<object[]> GetCsvValues() =>
        CsvData.Rows("StreamCiphers", "chacha20rfc7539.csv")
            .Select(v => new object[]
            {
                CsvData.Hex(v[0]), // key
                CsvData.Hex(v[1]), // nonce
                CsvData.Hex(v[2]), // data
                CsvData.Hex(v[3]) // encrypted
            });
}