namespace Enigma.Cryptography.Otp;

/// <summary>
/// Factory interface for creating TOTP (RFC 6238) services.
/// </summary>
public interface ITotpServiceFactory
{
    /// <summary>
    /// Creates a TOTP service for the given secret.
    /// </summary>
    /// <param name="secret">The shared secret. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="digits">The number of digits in the generated code. Must be between 4 and 9. Default is 6.</param>
    /// <param name="periodSeconds">The time step in seconds. Must be greater than zero. Default is 30.</param>
    /// <param name="algorithm">The HMAC hash algorithm. Default is <see cref="OtpHashAlgorithm.Sha1"/>.</param>
    /// <returns>An <see cref="ITotpService"/> configured with the supplied parameters.</returns>
    ITotpService CreateTotpService(byte[] secret, int digits = 6, int periodSeconds = 30, OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1);
}
