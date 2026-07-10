using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using System.Buffers;
using System.IO;
using System.Threading.Tasks;
using System.Threading;
using System;

namespace Enigma.Cryptography.Hmac;

/// <summary>
/// Provides HMAC (RFC 2104) computation for byte arrays and streams.
/// </summary>
/// <remarks>
/// The key is caller-owned: the service uses the provided array as-is and never clears it.
/// The caller is responsible for clearing sensitive key material when it is no longer needed.
/// A fresh <see cref="HMac"/> is created and initialized on every call, so a single instance is
/// safe to reuse across sequential calls.
/// </remarks>
public sealed class HmacService : IHmacService
{
    private readonly Func<IDigest> _digestFactory;
    private readonly byte[] _key;
    private readonly int _bufferSize;
    private readonly ArrayPool<byte> _arrayPool;

    /// <summary>
    /// Initializes a new instance of the <see cref="HmacService"/> class.
    /// </summary>
    /// <param name="digestFactory">Factory function that creates the underlying digest used by the HMAC.</param>
    /// <param name="key">The secret key. This array is caller-owned and is never cleared by the service.</param>
    /// <param name="bufferSize">Size of the buffer used for reading from input streams. Default is 4096 bytes.</param>
    /// <exception cref="ArgumentNullException"><paramref name="digestFactory"/> or <paramref name="key"/> is <c>null</c>.</exception>
    public HmacService(Func<IDigest> digestFactory, byte[] key, int bufferSize = CryptoDefaults.StreamBufferSize)
    {
        _digestFactory = digestFactory ?? throw new ArgumentNullException(nameof(digestFactory));
        _key = key ?? throw new ArgumentNullException(nameof(key));
        _bufferSize = bufferSize;
        _arrayPool = ArrayPool<byte>.Shared;
    }

    /// <inheritdoc />
    public byte[] ComputeHmac(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));

        var mac = CreateMac();
        mac.BlockUpdate(data, 0, data.Length);

        var output = new byte[mac.GetMacSize()];
        mac.DoFinal(output, 0);
        return output;
    }

    /// <inheritdoc />
    public async Task<byte[]> ComputeHmacAsync(
        Stream input,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));

        cancellationToken.ThrowIfCancellationRequested();

        var mac = CreateMac();

        // Rent a buffer from the pool
        var buffer = _arrayPool.Rent(_bufferSize);

        try
        {
            int bytesRead;

            // Read from the input stream
            while ((bytesRead = await input.ReadAsync(buffer, 0, _bufferSize, cancellationToken).ConfigureAwait(false)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // Update the MAC with the read data
                mac.BlockUpdate(buffer, 0, bytesRead);

                // Report progress
                progress?.Report(bytesRead);
            }

            // Compute and return the MAC
            var output = new byte[mac.GetMacSize()];
            mac.DoFinal(output, 0);
            return output;
        }
        finally
        {
            // Return the buffer to the pool and clear it
            _arrayPool.Return(buffer, clearArray: true);
        }
    }

    private HMac CreateMac()
    {
        var mac = new HMac(_digestFactory());
        mac.Init(new KeyParameter(_key));
        return mac;
    }
}
