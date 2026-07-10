using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto;
using System;

namespace Enigma.Cryptography.BlockCiphers;

/// <summary>
/// Factory for creating various block cipher parameters used in cryptographic operations.
/// This class implements the <see cref="IBlockCipherParametersFactory"/> interface and 
/// provides methods to create parameters for different cipher modes including ECB, CBC, 
/// SIC (CTR mode), and GCM, with appropriate initialization vectors and authentication data.
/// </summary>
public sealed class BlockCipherParametersFactory : IBlockCipherParametersFactory
{
    /// <inheritdoc />
    public ICipherParameters CreateEcbParameters(byte[] key)
        => new KeyParameter(key);

    /// <inheritdoc />
    public ICipherParameters CreateCbcParameters(byte[] key, byte[] iv)
        => new ParametersWithIV(new KeyParameter(key), iv);

    /// <inheritdoc />
    public ICipherParameters CreateSicParameters(byte[] key, byte[] nonce)
        => new ParametersWithIV(new KeyParameter(key), nonce);

    /// <inheritdoc />
    public ICipherParameters CreateGcmParameters(byte[] key, byte[] nonce, int macSize = 128)
    {
        if (!GcmMacSize.IsValid(macSize))
            throw new ArgumentException(GcmMacSize.RangeDescription, nameof(macSize));

        return new AeadParameters(new KeyParameter(key), macSize, nonce);
    }

    /// <inheritdoc />
    public ICipherParameters CreateGcmParameters(byte[] key, byte[] nonce, byte[] associatedText, int macSize = 128)
    {
        if (!GcmMacSize.IsValid(macSize))
            throw new ArgumentException(GcmMacSize.RangeDescription, nameof(macSize));

        return new AeadParameters(new KeyParameter(key), macSize, nonce, associatedText);
    }
}