using Enigma.Cryptography.PQC;
using Enigma.Cryptography.Utils;
using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace UnitTests.PQC;

// ReSharper disable once InconsistentNaming
public class MLDsaTests
{
    [Fact]
    public async Task Verify_ValidSignature_ReturnsTrue()
    {
        var service = new MLDsaServiceFactory().CreateDsa87Service();
        
        var publicKeyInput = new FileStream(Path.Combine("PQC", "dsa87_A_public.pem"), FileMode.Open, FileAccess.Read);
        var publicKey = PemUtils.LoadKey(publicKeyInput);
        
        var messageData = await File.ReadAllBytesAsync(Path.Combine("PQC", "message.txt"), cancellationToken: TestContext.Current.CancellationToken);
        var signature = await File.ReadAllBytesAsync(Path.Combine("PQC", "signature.bin"), cancellationToken: TestContext.Current.CancellationToken);
        var isValid = service.Verify(messageData, signature, publicKey);
        
        Assert.True(isValid);
    }
    
    [Fact]
    public async Task Verify_WrongKey_ReturnsFalse()
    {
        var service = new MLDsaServiceFactory().CreateDsa87Service();
        
        var publicKeyInput = new FileStream(Path.Combine("PQC", "dsa87_B_public.pem"), FileMode.Open, FileAccess.Read);
        var publicKey = PemUtils.LoadKey(publicKeyInput);
        
        var messageData = await File.ReadAllBytesAsync(Path.Combine("PQC", "message.txt"), cancellationToken: TestContext.Current.CancellationToken);
        var signature = await File.ReadAllBytesAsync(Path.Combine("PQC", "signature.bin"), cancellationToken: TestContext.Current.CancellationToken);
        var isValid = service.Verify(messageData, signature, publicKey);
        
        Assert.False(isValid);
    }
}