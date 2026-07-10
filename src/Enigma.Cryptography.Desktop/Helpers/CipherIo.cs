using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Enigma.Cryptography.Desktop.Helpers;

/// <summary>
/// Shared file-or-text plumbing for the symmetric cipher pages. A cipher operation is expressed as a
/// <see cref="CipherOperation"/> (a <see cref="Stream"/>→<see cref="Stream"/> transform); this helper
/// either streams a file on disk (large data, progress + cancel) or runs the same transform over an
/// in-memory buffer and returns the transformed bytes (small text-box data). The library's crypto work
/// is pushed onto a background thread via <see cref="Task.Run(Func{Task}, CancellationToken)"/> so the
/// UI thread stays responsive.
///
/// The library reports progress as per-chunk byte deltas; this helper knows the total input size, so it
/// converts those deltas into the 0-100 percentage the page overlay expects (see <see cref="PercentProgress"/>).
/// </summary>
internal static class CipherIo
{
    /// <summary>
    /// A symmetric cipher operation: reads from <paramref name="input"/>, writes the transformed bytes to
    /// <paramref name="output"/>, reporting per-chunk byte deltas through <paramref name="progress"/> and
    /// honouring <paramref name="cancellationToken"/>.
    /// </summary>
    public delegate Task CipherOperation(
        Stream input,
        Stream output,
        IProgress<int> progress,
        CancellationToken cancellationToken);

    /// <summary>Streams <paramref name="inputPath"/> through <paramref name="operation"/> into <paramref name="outputPath"/>.</summary>
    public static async Task RunFileAsync(
        string inputPath,
        string outputPath,
        CipherOperation operation,
        IProgress<int> percentProgress,
        CancellationToken cancellationToken)
    {
        await using var input = File.OpenRead(inputPath);
        await using var output = File.Create(outputPath);
        var progress = new PercentProgress(input.Length, percentProgress);
        await Task.Run(() => operation(input, output, progress, cancellationToken), cancellationToken);
    }

    /// <summary>Runs <paramref name="operation"/> over <paramref name="inputBytes"/> in memory and returns the result.</summary>
    public static async Task<byte[]> RunBufferedAsync(
        byte[] inputBytes,
        CipherOperation operation,
        IProgress<int> percentProgress,
        CancellationToken cancellationToken)
    {
        using var input = new MemoryStream(inputBytes);
        using var output = new MemoryStream();
        var progress = new PercentProgress(inputBytes.Length, percentProgress);
        await Task.Run(() => operation(input, output, progress, cancellationToken), cancellationToken);
        return output.ToArray();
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
