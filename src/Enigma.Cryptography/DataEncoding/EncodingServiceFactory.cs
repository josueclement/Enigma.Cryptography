namespace Enigma.Cryptography.DataEncoding;

/// <summary>
/// Default <see cref="IEncodingServiceFactory"/> implementation, creating the built-in Base64,
/// hexadecimal and Base32 encoders.
/// </summary>
public sealed class EncodingServiceFactory : IEncodingServiceFactory
{
    /// <inheritdoc />
    public IEncodingService CreateBase64Service() => new Base64Service();

    /// <inheritdoc />
    public IEncodingService CreateHexService() => new HexService();

    /// <inheritdoc />
    public IEncodingService CreateBase32Service() => new Base32Service();
}
