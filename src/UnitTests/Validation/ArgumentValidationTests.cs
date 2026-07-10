using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.BlockCiphers;
using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Extensions;
using Enigma.Cryptography.Hash;
using Enigma.Cryptography.KDF;
using Enigma.Cryptography.Padding;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.StreamCiphers;
using Enigma.Cryptography.Utils;
using Enigma.Cryptography.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace UnitTests.Validation;

public class ArgumentValidationTests
{
    // S5 - RandomUtils
    [Fact]
    public void RandomUtils_ZeroSize_Throws()
        => Assert.Throws<ArgumentException>(() => RandomUtils.GenerateRandomBytes(0));

    [Fact]
    public void RandomUtils_NegativeSize_Throws()
        => Assert.Throws<ArgumentException>(() => RandomUtils.GenerateRandomBytes(-1));

    // S5 - Pbkdf2Service
    [Fact]
    public void Pbkdf2_NullPassword_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Pbkdf2Service().GenerateKey(32, null!, new byte[16]));

    [Fact]
    public void Pbkdf2_NullSalt_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Pbkdf2Service().GenerateKey(32, "pass", null!));

    [Fact]
    public void Pbkdf2_ZeroSize_Throws()
        => Assert.Throws<ArgumentException>(() => new Pbkdf2Service().GenerateKey(0, "pass", new byte[16]));

    [Fact]
    public void Pbkdf2_ZeroIterations_Throws()
        => Assert.Throws<ArgumentException>(() => new Pbkdf2Service().GenerateKey(32, "pass", new byte[16], 0));

    // S5 - Argon2Service
    [Fact]
    public void Argon2_NullPasswordBytes_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Argon2Service().GenerateKey(32, null!, new byte[16]));

    [Fact]
    public void Argon2_NullSalt_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Argon2Service().GenerateKey(32, new byte[8], null!));

    [Fact]
    public void Argon2_ZeroSize_Throws()
        => Assert.Throws<ArgumentException>(() => new Argon2Service().GenerateKey(0, new byte[8], new byte[16]));

    // S5 - Base64Service
    [Fact]
    public void Base64_EncodeNull_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Base64Service().Encode(null!));

    [Fact]
    public void Base64_DecodeNull_Throws()
        => Assert.Throws<ArgumentNullException>(() => new Base64Service().Decode(null!));

    // S5 - HexService
    [Fact]
    public void Hex_EncodeNull_Throws()
        => Assert.Throws<ArgumentNullException>(() => new HexService().Encode(null!));

    [Fact]
    public void Hex_DecodeNull_Throws()
        => Assert.Throws<ArgumentNullException>(() => new HexService().Decode(null!));

    // S5 - PaddingService
    [Fact]
    public void Padding_PadNullData_Throws()
    {
        var service = new PaddingServiceFactory().CreatePkcs7Service();
        Assert.Throws<ArgumentNullException>(() => service.Pad(null!, 16));
    }

    [Fact]
    public void Padding_UnpadNullData_Throws()
    {
        var service = new PaddingServiceFactory().CreatePkcs7Service();
        Assert.Throws<ArgumentNullException>(() => service.Unpad(null!, 16));
    }

    // S5 - NoPaddingService
    [Fact]
    public void NoPadding_PadNullData_Throws()
        => Assert.Throws<ArgumentNullException>(() => new NoPaddingService().Pad(null!, 16));

    [Fact]
    public void NoPadding_UnpadNullData_Throws()
        => Assert.Throws<ArgumentNullException>(() => new NoPaddingService().Unpad(null!, 16));

    // S5 - HashService
    [Fact]
    public async Task Hash_NullInput_Throws()
    {
        var service = new HashService(() => new Sha256Digest());
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.HashAsync(null!, cancellationToken: TestContext.Current.CancellationToken));
    }

    // S5 - BlockCipherService
    [Fact]
    public async Task BlockCipher_EncryptNullInput_Throws()
    {
        var engineFactory = new BlockCipherEngineFactory();
        var service = new BlockCipherServiceFactory().CreateCbcService(engineFactory.CreateAesEngine);
        var parameters = new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]);
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.EncryptAsync(null!, new MemoryStream(), parameters, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task BlockCipher_EncryptNullOutput_Throws()
    {
        var engineFactory = new BlockCipherEngineFactory();
        var service = new BlockCipherServiceFactory().CreateCbcService(engineFactory.CreateAesEngine);
        var parameters = new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]);
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.EncryptAsync(new MemoryStream(), null!, parameters, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task BlockCipher_EncryptNullParameters_Throws()
    {
        var engineFactory = new BlockCipherEngineFactory();
        var service = new BlockCipherServiceFactory().CreateCbcService(engineFactory.CreateAesEngine);
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.EncryptAsync(new MemoryStream(), new MemoryStream(), null!, cancellationToken: TestContext.Current.CancellationToken));
    }

    // S5 - StreamCipherService
    [Fact]
    public async Task StreamCipher_EncryptNullKey_Throws()
    {
        var factory = new StreamCipherServiceFactory();
        var service = factory.CreateChaCha20Service();
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.EncryptAsync(new MemoryStream(), new MemoryStream(), null!, new byte[8], cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task StreamCipher_EncryptNullNonce_Throws()
    {
        var factory = new StreamCipherServiceFactory();
        var service = factory.CreateChaCha20Service();
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.EncryptAsync(new MemoryStream(), new MemoryStream(), new byte[32], null!, cancellationToken: TestContext.Current.CancellationToken));
    }

    // S5 - PublicKeyService
    [Fact]
    public void PublicKey_EncryptNullData_Throws()
    {
        var service = new PublicKeyServiceFactory().CreateRsaService();
        var keyPair = service.GenerateKeyPair(2048);
        Assert.Throws<ArgumentNullException>(() => service.Encrypt(null!, keyPair.Public));
    }

    [Fact]
    public void PublicKey_EncryptNullKey_Throws()
    {
        var service = new PublicKeyServiceFactory().CreateRsaService();
        Assert.Throws<ArgumentNullException>(() => service.Encrypt(new byte[] { 1 }, null!));
    }

    // S5 - MLDsaService
    [Fact]
    public void MLDsa_SignNullData_Throws()
    {
        var service = new MLDsaServiceFactory().CreateDsa44Service();
        var keyPair = service.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => service.Sign(null!, keyPair.Private));
    }

    [Fact]
    public void MLDsa_SignNullKey_Throws()
    {
        var service = new MLDsaServiceFactory().CreateDsa44Service();
        Assert.Throws<ArgumentNullException>(() => service.Sign(new byte[] { 1 }, null!));
    }

    [Fact]
    public void MLDsa_VerifyNullSignature_Throws()
    {
        var service = new MLDsaServiceFactory().CreateDsa44Service();
        var keyPair = service.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => service.Verify(new byte[] { 1 }, null!, keyPair.Public));
    }

    // S5 - MLKemService
    [Fact]
    public void MLKem_EncapsulateNullKey_Throws()
    {
        var service = new MLKemServiceFactory().CreateKem512Service();
        Assert.Throws<ArgumentNullException>(() => service.Encapsulate(null!));
    }

    [Fact]
    public void MLKem_DecapsulateNullEncapsulation_Throws()
    {
        var service = new MLKemServiceFactory().CreateKem512Service();
        var keyPair = service.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => service.Decapsulate(null!, keyPair.Private));
    }

    [Fact]
    public void MLKem_DecapsulateNullKey_Throws()
    {
        var service = new MLKemServiceFactory().CreateKem512Service();
        Assert.Throws<ArgumentNullException>(() => service.Decapsulate(new byte[100], null!));
    }

    // S5 - PemUtils
    [Fact]
    public void PemUtils_SaveKeyNullKey_Throws()
        => Assert.Throws<ArgumentNullException>(() => PemUtils.SaveKey(null!, new MemoryStream()));

    [Fact]
    public void PemUtils_SaveKeyNullOutput_Throws()
    {
        var service = new PublicKeyServiceFactory().CreateRsaService();
        var keyPair = service.GenerateKeyPair(2048);
        Assert.Throws<ArgumentNullException>(() => PemUtils.SaveKey(keyPair.Public, null!));
    }

    [Fact]
    public void PemUtils_LoadKeyNullInput_Throws()
        => Assert.Throws<ArgumentNullException>(() => PemUtils.LoadKey(null!));

    [Fact]
    public void PemUtils_LoadPrivateKeyNullInput_Throws()
        => Assert.Throws<ArgumentNullException>(() => PemUtils.LoadPrivateKey(null!, "password"));

    [Fact]
    public void PemUtils_LoadPrivateKeyNullPassword_Throws()
        => Assert.Throws<ArgumentNullException>(() => PemUtils.LoadPrivateKey(new MemoryStream(), null!));

    // X509CertificateService
    [Fact]
    public void X509_GenerateSelfSigned_NullKeyPair_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        Assert.Throws<ArgumentNullException>(() =>
            service.GenerateSelfSignedCertificate(null!, new Org.BouncyCastle.Asn1.X509.X509Name("CN=Test"),
                DateTime.UtcNow, DateTime.UtcNow.AddYears(1)));
    }

    [Fact]
    public void X509_GenerateSelfSigned_NullSubject_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        Assert.Throws<ArgumentNullException>(() =>
            service.GenerateSelfSignedCertificate(keyPair, null!,
                DateTime.UtcNow, DateTime.UtcNow.AddYears(1)));
    }

    [Fact]
    public void X509_GenerateCsr_NullKeyPair_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        Assert.Throws<ArgumentNullException>(() =>
            service.GenerateCsr(null!, new Org.BouncyCastle.Asn1.X509.X509Name("CN=Test")));
    }

    [Fact]
    public void X509_GenerateCsr_NullSubject_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        Assert.Throws<ArgumentNullException>(() =>
            service.GenerateCsr(keyPair, null!));
    }

    [Fact]
    public void X509_VerifyCsr_NullCsr_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        Assert.Throws<ArgumentNullException>(() => service.VerifyCsr(null!));
    }

    // X509Utils
    [Fact]
    public void X509Utils_LoadCertificate_NullData_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.LoadCertificate(null!));

    [Fact]
    public void X509Utils_LoadCertificateFromPem_NullInput_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.LoadCertificateFromPem(null!));

    [Fact]
    public void X509Utils_SaveCertificate_NullCert_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.SaveCertificate(null!));

    [Fact]
    public void X509Utils_SaveCertificateToPem_NullCert_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.SaveCertificateToPem(null!, new MemoryStream()));

    [Fact]
    public void X509Utils_SaveCertificateToPem_NullOutput_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        var cert = service.GenerateSelfSignedCertificate(keyPair,
            new Org.BouncyCastle.Asn1.X509.X509Name("CN=Test"),
            DateTime.UtcNow, DateTime.UtcNow.AddYears(1));
        Assert.Throws<ArgumentNullException>(() => X509Utils.SaveCertificateToPem(cert, null!));
    }

    [Fact]
    public void X509Utils_ExportToPfx_NullCert_Throws()
    {
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        Assert.Throws<ArgumentNullException>(() =>
            X509Utils.ExportToPfx("alias", null!, keyPair.Private, "pass"));
    }

    [Fact]
    public void X509Utils_ExportToPfx_NullPassword_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        var cert = service.GenerateSelfSignedCertificate(keyPair,
            new Org.BouncyCastle.Asn1.X509.X509Name("CN=Test"),
            DateTime.UtcNow, DateTime.UtcNow.AddYears(1));
        Assert.Throws<ArgumentNullException>(() =>
            X509Utils.ExportToPfx("alias", cert, keyPair.Private, null!));
    }

    [Fact]
    public void X509Utils_LoadFromPfx_NullData_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.LoadFromPfx(null!, "pass"));

    [Fact]
    public void X509Utils_LoadFromPfx_NullPassword_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.LoadFromPfx(new byte[] { 1 }, null!));

    [Fact]
    public void X509Utils_GetCertificateInfo_NullCert_Throws()
        => Assert.Throws<ArgumentNullException>(() => X509Utils.GetCertificateInfo(null!));

    [Fact]
    public void X509_ValidateChain_NullCert_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        Assert.Throws<ArgumentNullException>(() =>
            service.ValidateChain(null!, Array.Empty<Org.BouncyCastle.X509.X509Certificate>()));
    }

    [Fact]
    public void X509_ValidateChain_NullTrustAnchors_Throws()
    {
        var service = new X509CertificateServiceFactory().CreateX509CertificateService();
        var keyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        var cert = service.GenerateSelfSignedCertificate(keyPair,
            new Org.BouncyCastle.Asn1.X509.X509Name("CN=Test"),
            DateTime.UtcNow, DateTime.UtcNow.AddYears(1));
        Assert.Throws<ArgumentNullException>(() => service.ValidateChain(cert, null!));
    }

    // S4 - ReadLengthValue max length
    [Fact]
    public void ReadLengthValue_ExceedsMaxLength_Throws()
    {
        using var ms = new MemoryStream();
        // Write a length value of 100 bytes
        ms.WriteInt(100);
        ms.Position = 0;
        // But set max to 50
        Assert.Throws<InvalidOperationException>(() => ms.ReadLengthValue(maxLength: 50));
    }

    [Fact]
    public void ReadLengthValue_NegativeLength_Throws()
    {
        using var ms = new MemoryStream();
        ms.WriteInt(-5);
        ms.Position = 0;
        Assert.Throws<InvalidOperationException>(() => ms.ReadLengthValue());
    }

    // PHASE07 - constructor factory-delegate null checks
    [Fact]
    public void BlockCipher_NullCipherFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new BlockCipherService((Func<IBufferedCipher>)null!));

    [Fact]
    public void StreamCipher_NullCipherFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new StreamCipherService(null!));

    [Fact]
    public void Hash_NullDigestFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new HashService(null!));

    [Fact]
    public void PublicKey_NullCipherFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new PublicKeyService(null!, null!, null!));

    [Fact]
    public void MLDsa_NullParametersFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new MLDsaService(null!));

    [Fact]
    public void MLKem_NullParametersFactory_Throws()
        => Assert.Throws<ArgumentNullException>(() => new MLKemService(null!));

    // PHASE07 - numeric range checks
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void PublicKey_GenerateKeyPair_NonPositiveKeySize_Throws(int keySize)
    {
        var service = new PublicKeyServiceFactory().CreateRsaService();
        Assert.Throws<ArgumentException>(() => service.GenerateKeyPair(keySize));
    }

    [Fact]
    public void Argon2_ZeroIterations_Throws()
        => Assert.Throws<ArgumentException>(() => new Argon2Service().GenerateKey(32, new byte[8], new byte[16], iterations: 0));

    [Fact]
    public void Argon2_NonPositiveParallelism_Throws()
        => Assert.Throws<ArgumentException>(() => new Argon2Service().GenerateKey(32, new byte[8], new byte[16], parallelism: 0));

    [Fact]
    public void Argon2_NonPositiveMemoryPowOfTwo_Throws()
        => Assert.Throws<ArgumentException>(() => new Argon2Service().GenerateKey(32, new byte[8], new byte[16], memoryPowOfTwo: 0));

    // PHASE07 - GCM MAC size validation (library is the single source of truth)
    [Theory]
    [InlineData(0)]
    [InlineData(-8)]
    [InlineData(24)]   // below the 32-bit minimum
    [InlineData(100)]  // not a multiple of 8
    [InlineData(136)]  // above the 128-bit maximum
    public void Gcm_InvalidMacSize_Throws(int macSize)
    {
        var factory = new BlockCipherParametersFactory();
        Assert.Throws<ArgumentException>(() => factory.CreateGcmParameters(new byte[16], new byte[12], macSize));
        Assert.Throws<ArgumentException>(() => factory.CreateGcmParameters(new byte[16], new byte[12], new byte[4], macSize));
    }

    [Theory]
    [InlineData(32)]
    [InlineData(96)]
    [InlineData(128)]
    public void Gcm_ValidMacSize_Succeeds(int macSize)
    {
        var factory = new BlockCipherParametersFactory();
        Assert.NotNull(factory.CreateGcmParameters(new byte[16], new byte[12], macSize));
        Assert.NotNull(factory.CreateGcmParameters(new byte[16], new byte[12], new byte[4], macSize));
    }
}
