namespace Enigma.Cryptography.X509;

/// <summary>
/// Factory class for creating X.509 certificate service instances.
/// </summary>
public sealed class X509CertificateServiceFactory : IX509CertificateServiceFactory
{
    /// <inheritdoc />
    public IX509CertificateService CreateX509CertificateService(string signatureAlgorithm = SignatureAlgorithms.Sha256WithRsa)
        => new X509CertificateService(signatureAlgorithm);
}
