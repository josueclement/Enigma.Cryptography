using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Enigma.Cryptography.Desktop.Helpers;

/// <summary>
/// Shared file-or-text plumbing for the digest pages (Hash, HMAC). A digest operation is expressed as a
/// <see cref="DigestOperation"/> (a <see cref="Stream"/>→<c>byte[]</c> transform); this helper either
/// streams a file on disk (large data, progress + cancel) or runs the same transform over an in-memory
/// buffer (small text-box data) and returns the computed digest. The library's crypto work is pushed onto
/// a background thread via <see cref="Task.Run{TResult}(Func{Task{TResult}}, CancellationToken)"/> so the
/// UI thread stays responsive.
///
/// The library reports progress as per-chunk byte deltas; this helper knows the total input size, so it
/// converts those deltas into the 0-100 percentage the page overlay expects (see <see cref="PercentProgress"/>).
/// This mirrors <see cref="CipherIo"/>, which does the equivalent for the stream-transforming cipher pages.
/// </summary>
internal static class DigestIo
{
    /// <summary>
    /// A digest operation: reads from <paramref name="input"/> and returns the computed digest, reporting
    /// per-chunk byte deltas through <paramref name="progress"/> and honouring <paramref name="cancellationToken"/>.
    /// </summary>
    public delegate Task<byte[]> DigestOperation(
        Stream input,
        IProgress<int> progress,
        CancellationToken cancellationToken);

    /// <summary>Streams <paramref name="inputPath"/> through <paramref name="operation"/> and returns the digest.</summary>
    public static async Task<byte[]> RunFileAsync(
        string inputPath,
        DigestOperation operation,
        IProgress<int> percentProgress,
        CancellationToken cancellationToken)
    {
        await using var input = File.OpenRead(inputPath);
        var progress = new PercentProgress(input.Length, percentProgress);
        return await Task.Run(() => operation(input, progress, cancellationToken), cancellationToken);
    }

    /// <summary>Runs <paramref name="operation"/> over <paramref name="inputBytes"/> in memory and returns the digest.</summary>
    public static async Task<byte[]> RunBufferedAsync(
        byte[] inputBytes,
        DigestOperation operation,
        IProgress<int> percentProgress,
        CancellationToken cancellationToken)
    {
        using var input = new MemoryStream(inputBytes);
        var progress = new PercentProgress(inputBytes.Length, percentProgress);
        return await Task.Run(() => operation(input, progress, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Accumulates the library's per-chunk byte deltas and forwards the running total as a 0-100 percentage
    /// to <paramref name="percentSink"/>. Reports are serial (driven by the library's single read loop), so
    /// the running total needs no synchronisation.
    /// </summary>
    private sealed class PercentProgress(long total, IProgress<int> percentSink) : IProgress<int>
    {
        private long _processed;

        public void Report(int deltaBytes)
        {
            _processed += deltaBytes;
            var percent = total <= 0 ? 100 : (int)Math.Min(100, _processed * 100 / total);
            percentSink.Report(percent);
        }
    }
}
