using Enigma.Cryptography.PublicKey;
using Org.BouncyCastle.Crypto;
using System.Text;
using Xunit;

namespace UnitTests.PublicKey;

/// <summary>
/// Generates a single RSA-2048 key pair shared across the OAEP tests to avoid
/// regenerating an expensive key pair for every case.
/// </summary>
public sealed class RsaOaepKeyFixture
{
    public AsymmetricCipherKeyPair KeyPair { get; } =
        new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
}

public class RsaOaepTests(RsaOaepKeyFixture fixture) : IClassFixture<RsaOaepKeyFixture>
{
    private readonly AsymmetricCipherKeyPair _keyPair = fixture.KeyPair;

    [Fact]
    public void CreateRsaOaepService_Default_RoundTrips()
    {
        var service = new PublicKeyServiceFactory().CreateRsaOaepService();

        var plaintext = Encoding.UTF8.GetBytes("Hello, RSA-OAEP round-trip!");
        var encrypted = service.Encrypt(plaintext, _keyPair.Public);
        var decrypted = service.Decrypt(encrypted, _keyPair.Private);

        Assert.Equal(plaintext, decrypted);
    }

    [Theory]
    [InlineData(RsaOaepHash.Sha1)]
    [InlineData(RsaOaepHash.Sha256)]
    [InlineData(RsaOaepHash.Sha384)]
    [InlineData(RsaOaepHash.Sha512)]
    public void CreateRsaOaepService_AllHashes_RoundTrip(RsaOaepHash hash)
    {
        var service = new PublicKeyServiceFactory().CreateRsaOaepService(hash);

        var plaintext = Encoding.UTF8.GetBytes($"OAEP with {hash}");
        var encrypted = service.Encrypt(plaintext, _keyPair.Public);
        var decrypted = service.Decrypt(encrypted, _keyPair.Private);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void CreateRsaOaepService_DefaultHash_IsSha256()
    {
        var factory = new PublicKeyServiceFactory();
        var defaultService = factory.CreateRsaOaepService();

        var plaintext = Encoding.UTF8.GetBytes("pin the default OAEP hash");
        var encrypted = defaultService.Encrypt(plaintext, _keyPair.Public);

        // The default must be SHA-256: an explicit SHA-256 service decrypts it,
        // while any other hash (e.g. SHA-512) fails.
        var sha256Decrypted = factory.CreateRsaOaepService(RsaOaepHash.Sha256)
            .Decrypt(encrypted, _keyPair.Private);
        Assert.Equal(plaintext, sha256Decrypted);

        Assert.ThrowsAny<InvalidCipherTextException>(
            () => factory.CreateRsaOaepService(RsaOaepHash.Sha512).Decrypt(encrypted, _keyPair.Private));
    }

    [Fact]
    public void CreateRsaOaepService_DecryptWithMismatchedHash_Throws()
    {
        var factory = new PublicKeyServiceFactory();
        var encryptService = factory.CreateRsaOaepService(RsaOaepHash.Sha256);
        var decryptService = factory.CreateRsaOaepService(RsaOaepHash.Sha512);

        var plaintext = Encoding.UTF8.GetBytes("mismatched OAEP hash");
        var encrypted = encryptService.Encrypt(plaintext, _keyPair.Public);

        Assert.ThrowsAny<InvalidCipherTextException>(
            () => decryptService.Decrypt(encrypted, _keyPair.Private));
    }

    [Fact]
    public void CreateRsaOaepService_SignVerify_RoundTrips()
    {
        var service = new PublicKeyServiceFactory().CreateRsaOaepService();

        var data = Encoding.UTF8.GetBytes("Data to sign and verify");
        var signature = service.Sign(data, _keyPair.Private);
        var isValid = service.Verify(data, signature, _keyPair.Public);

        Assert.True(isValid);
    }
}
