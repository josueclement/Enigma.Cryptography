using System;
using System.Globalization;
using System.Threading;

namespace Enigma.Cryptography.Cli.Io;

/// <summary>
/// An <see cref="IProgress{T}"/> that renders progress to standard error, keeping standard
/// output reserved for results. It consumes the library's streaming convention of reporting
/// per-chunk byte <em>deltas</em> (not cumulative totals) and accumulates them internally.
/// Attach it to long file operations via the shared <c>--progress</c> flag (wired by the
/// streaming commands that need it).
/// </summary>
public sealed class StderrProgressReporter : IProgress<int>
{
    private readonly long _totalBytes;
    private long _processedBytes;

    /// <summary>
    /// Creates a reporter.
    /// </summary>
    /// <param name="totalBytes">
    /// The expected total, used to render a percentage; pass a non-positive value when the total
    /// is unknown, in which case only the running byte count is shown.
    /// </param>
    public StderrProgressReporter(long totalBytes)
    {
        _totalBytes = totalBytes;
    }

    /// <summary>Accumulates a per-chunk byte delta and repaints the stderr progress line.</summary>
    /// <param name="deltaBytes">Bytes processed since the previous report.</param>
    public void Report(int deltaBytes)
    {
        long processed = Interlocked.Add(ref _processedBytes, deltaBytes);

        if (_totalBytes > 0)
        {
            double percent = Math.Min(100d, processed * 100d / _totalBytes);
            Console.Error.Write(string.Format(
                CultureInfo.InvariantCulture,
                "\rProgress: {0,6:0.0}% ({1}/{2} bytes)",
                percent, processed, _totalBytes));
        }
        else
        {
            Console.Error.Write(string.Format(
                CultureInfo.InvariantCulture,
                "\rProgress: {0} bytes",
                processed));
        }
    }

    /// <summary>Writes a trailing newline so the final progress line is not overwritten.</summary>
    public void Complete() => Console.Error.WriteLine();
}
