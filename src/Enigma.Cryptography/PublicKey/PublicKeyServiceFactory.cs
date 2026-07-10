using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Security;
using System;

namespace Enigma.Cryptography.PublicKey;

/// <summary>
/// Factory class for creating public key cryptography service instances.
/// Provides methods to create specific implementations of <see cref="IPublicKeyService"/>,
/// configured with appropriate cryptographic engines and algorithms.
/// </summary>
/// <remarks>
/// This factory simplifies the creation of cryptographic service instances by encapsulating
/// the configuration of underlying cryptographic components from the BouncyCastle library.
/// Currently supports RSA encryption (PKCS#1 v1.5 and OAEP) with configurable signing algorithms.
/// </remarks>
public sealed class PublicKeyServiceFactory : IPublicKeyServiceFactory
{
    /// <inheritdoc />
    public IPublicKeyService CreateRsaService(string signerAlgorithm = SignatureAlgorithms.Sha256WithRsa)
        => new PublicKeyService(
            cipherFactory: () => new Pkcs1Encoding(new RsaEngine()),
            keyPairGeneratorFactory: () => new RsaKeyPairGenerator(),
            signerFactory: () => SignerUtilities.GetSigner(signerAlgorithm));

    /// <inheritdoc />
    public IPublicKeyService CreateRsaOaepService(
        RsaOaepHash oaepHash = RsaOaepHash.Sha256,
        string signerAlgorithm = SignatureAlgorithms.Sha256WithRsa)
        => new PublicKeyService(
            cipherFactory: () => new OaepEncoding(new RsaEngine(), CreateDigest(oaepHash)),
            keyPairGeneratorFactory: () => new RsaKeyPairGenerator(),
            signerFactory: () => SignerUtilities.GetSigner(signerAlgorithm));

    private static IDigest CreateDigest(RsaOaepHash hash) => hash switch
    {
        RsaOaepHash.Sha1 => new Sha1Digest(),
        RsaOaepHash.Sha256 => new Sha256Digest(),
        RsaOaepHash.Sha384 => new Sha384Digest(),
        RsaOaepHash.Sha512 => new Sha512Digest(),
        _ => throw new ArgumentOutOfRangeException(nameof(hash), hash, "Unsupported OAEP hash algorithm."),
    };
}