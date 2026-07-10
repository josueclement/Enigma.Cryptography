using System.IO;
using System.Threading.Tasks;
using System.Threading;
using System;

namespace Enigma.Cryptography.Hmac;

/// <summary>
/// Defines operations for computing keyed-hash message authentication codes (HMAC) as
/// specified by RFC 2104. The key is supplied when the service is created.
/// </summary>
public interface IHmacService
{
    /// <summary>
    /// Computes the HMAC of the provided data.
    /// </summary>
    /// <param name="data">The data to authenticate.</param>
    /// <returns>The computed HMAC as a byte array.</returns>
    byte[] ComputeHmac(byte[] data);

    /// <summary>
    /// Asynchronously computes the HMAC of the data in the provided stream.
    /// </summary>
    /// <param name="input">The input stream containing data to authenticate. The stream will be read from its current position.</param>
    /// <param name="progress">Optional progress reporting mechanism that reports bytes processed.</param>
    /// <param name="cancellationToken">Optional cancellation token to cancel the operation.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the computed HMAC as a byte array.</returns>
    Task<byte[]> ComputeHmacAsync(
        Stream input,
        IProgress<int>? progress = null,
        CancellationToken cancellationToken = default);
}
