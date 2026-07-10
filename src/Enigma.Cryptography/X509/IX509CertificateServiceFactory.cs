namespace Enigma.Cryptography.X509;

/// <summary>
/// Factory for creating X.509 certificate service instances.
/// </summary>
public interface IX509CertificateServiceFactory
{
    /// <summary>
    /// Creates an X.509 certificate service configured with the specified signature algorithm.
    /// </summary>
    /// <param name="signatureAlgorithm">
    /// The signature algorithm for certificate and CSR generation.
    /// Default is <see cref="SignatureAlgorithms.Sha256WithRsa"/>. Other supported values are on
    /// <see cref="SignatureAlgorithms"/>.
    /// </param>
    /// <returns>An <see cref="IX509CertificateService"/> instance.</returns>
    IX509CertificateService CreateX509CertificateService(string signatureAlgorithm = SignatureAlgorithms.Sha256WithRsa);
}
