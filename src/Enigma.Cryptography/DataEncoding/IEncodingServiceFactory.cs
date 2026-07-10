namespace Enigma.Cryptography.DataEncoding;

/// <summary>
/// Factory for creating <see cref="IEncodingService"/> instances. Provided for consistency with the
/// other modules' service/factory pattern; the concrete encoders can also be instantiated directly.
/// </summary>
public interface IEncodingServiceFactory
{
    /// <summary>
    /// Creates a Base64 encoding service.
    /// </summary>
    /// <returns>An <see cref="IEncodingService"/> that encodes/decodes using Base64.</returns>
    IEncodingService CreateBase64Service();

    /// <summary>
    /// Creates a hexadecimal encoding service.
    /// </summary>
    /// <returns>An <see cref="IEncodingService"/> that encodes/decodes using hexadecimal representation.</returns>
    IEncodingService CreateHexService();

    /// <summary>
    /// Creates a Base32 (RFC 4648) encoding service.
    /// </summary>
    /// <returns>An <see cref="IEncodingService"/> that encodes/decodes using Base32.</returns>
    IEncodingService CreateBase32Service();
}
