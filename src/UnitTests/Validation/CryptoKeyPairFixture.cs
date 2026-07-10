using System;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.X509;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace UnitTests.Validation;

/// <summary>
/// Shared, generate-once key material for the argument-validation guard tests. Generating RSA-2048,
/// ML-DSA and ML-KEM key pairs (and a self-signed certificate) is expensive, and the guard tests only
/// need a <em>valid</em> instance to pass as the non-null argument they are not probing, so they can all
/// reuse one set through <see cref="Xunit.IClassFixture{TFixture}"/> instead of regenerating inside every
/// <c>[Fact]</c>.
/// </summary>
public sealed class CryptoKeyPairFixture
{
    public CryptoKeyPairFixture()
    {
        RsaKeyPair = new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048);
        MLDsaKeyPair = new MLDsaServiceFactory().CreateDsa44Service().GenerateKeyPair();
        MLKemKeyPair = new MLKemServiceFactory().CreateKem512Service().GenerateKeyPair();
        RsaSelfSignedCertificate = new X509CertificateServiceFactory()
            .CreateX509CertificateService()
            .GenerateSelfSignedCertificate(RsaKeyPair, new X509Name("CN=Test"),
                DateTime.UtcNow, DateTime.UtcNow.AddYears(1));
    }

    /// <summary>A 2048-bit RSA key pair.</summary>
    public AsymmetricCipherKeyPair RsaKeyPair { get; }

    /// <summary>An ML-DSA-44 key pair.</summary>
    public AsymmetricCipherKeyPair MLDsaKeyPair { get; }

    /// <summary>An ML-KEM-512 key pair.</summary>
    public AsymmetricCipherKeyPair MLKemKeyPair { get; }

    /// <summary>A self-signed certificate over <see cref="RsaKeyPair"/> (CN=Test, valid one year).</summary>
    public X509Certificate RsaSelfSignedCertificate { get; }
}
