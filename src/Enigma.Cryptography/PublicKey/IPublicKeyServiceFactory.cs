namespace Enigma.Cryptography.PublicKey;
/// <summary>
/// Factory responsible for creating instances of public-key cryptographic services.
/// Provides methods to instantiate specific implementations of <see cref="IPublicKeyService"/>
/// based on different algorithms.
/// </summary>
public interface IPublicKeyServiceFactory
{
    /// <summary>
    /// Creates an RSA-based implementation of the public-key service.
    /// </summary>
    /// <param name="signerAlgorithm">
    /// The algorithm used for digital signatures.
    /// Default is <see cref="SignatureAlgorithms.Sha256WithRsa"/>, which uses SHA-256 for hashing
    /// combined with RSA. Other supported values are on <see cref="SignatureAlgorithms"/>.
    /// </param>
    /// <returns>
    /// An initialized instance of <see cref="IPublicKeyService"/> configured to use RSA algorithm
    /// for cryptographic operations.
    /// </returns>
    /// <remarks>
    /// Encryption uses PKCS#1 v1.5 padding. For new applications prefer
    /// <see cref="CreateRsaOaepService"/>, which uses the padding-oracle-resistant OAEP scheme.
    /// </remarks>
    public IPublicKeyService CreateRsaService(string signerAlgorithm = SignatureAlgorithms.Sha256WithRsa);

    /// <summary>
    /// Creates an RSA-based implementation of the public-key service that uses OAEP
    /// (Optimal Asymmetric Encryption Padding) for encryption and decryption.
    /// </summary>
    /// <param name="oaepHash">
    /// The hash algorithm used by OAEP (for both the OAEP digest and the MGF1 mask generation).
    /// Defaults to <see cref="RsaOaepHash.Sha256"/>.
    /// </param>
    /// <param name="signerAlgorithm">
    /// The algorithm used for digital signatures produced by this service.
    /// Default is <see cref="SignatureAlgorithms.Sha256WithRsa"/>. Other supported values are on
    /// <see cref="SignatureAlgorithms"/>.
    /// </param>
    /// <returns>
    /// An initialized instance of <see cref="IPublicKeyService"/> configured to use RSA with OAEP
    /// for encryption/decryption.
    /// </returns>
    /// <remarks>
    /// OAEP is the modern recommendation over PKCS#1 v1.5 (<see cref="CreateRsaService"/>). Ciphertext
    /// produced with a given <paramref name="oaepHash"/> can only be decrypted with the same hash, and
    /// is not interchangeable with PKCS#1 v1.5 ciphertext.
    /// </remarks>
    public IPublicKeyService CreateRsaOaepService(
        RsaOaepHash oaepHash = RsaOaepHash.Sha256,
        string signerAlgorithm = SignatureAlgorithms.Sha256WithRsa);
}
