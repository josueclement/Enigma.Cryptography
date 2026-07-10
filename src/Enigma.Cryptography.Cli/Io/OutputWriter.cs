using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Enigma.Cryptography.Cli.Io;

/// <summary>
/// Writes a command's binary result to the CLI's shared output sinks: raw bytes to an
/// <c>--out</c> file when one is given, otherwise encoded text (hex/Base64/Base32) on a single
/// line to standard output. Diagnostics never travel this path — they go to standard error.
/// </summary>
public static class OutputWriter
{
    /// <summary>
    /// Writes <paramref name="data"/> either as raw bytes to <paramref name="outPath"/>, or, when
    /// no file is given (null/empty/"-"), as an <paramref name="encoding"/>-encoded line on stdout.
    /// </summary>
    /// <param name="data">The bytes to emit.</param>
    /// <param name="outPath">The <c>--out</c> file path, or null/empty/"-" for stdout.</param>
    /// <param name="encoding">The encoding used when writing to stdout.</param>
    /// <param name="cancellationToken">Cancels a slow file write.</param>
    public static async Task WriteAsync(byte[] data, string? outPath, OutputEncodingType encoding, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(outPath) && outPath != "-")
        {
            try
            {
                await File.WriteAllBytesAsync(outPath!, data, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot write output file '{outPath}': {ex.Message}");
            }

            return;
        }

        string encoded = OutputEncodingParser.CreateService(encoding).Encode(data);
        Console.Out.WriteLine(encoded);
    }
}
