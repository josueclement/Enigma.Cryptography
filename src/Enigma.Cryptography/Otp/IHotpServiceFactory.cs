namespace Enigma.Cryptography.Otp;

/// <summary>
/// Factory interface for creating HOTP (RFC 4226) services.
/// </summary>
public interface IHotpServiceFactory
{
    /// <summary>
    /// Creates an HOTP service for the given secret.
    /// </summary>
    /// <param name="secret">The shared secret. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="digits">The number of digits in the generated code. Must be between 4 and 9. Default is 6.</param>
    /// <param name="algorithm">The HMAC hash algorithm. Default is <see cref="OtpHashAlgorithm.Sha1"/>.</param>
    /// <returns>An <see cref="IHotpService"/> configured with the supplied parameters.</returns>
    IHotpService CreateHotpService(byte[] secret, int digits = 6, OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1);
}
