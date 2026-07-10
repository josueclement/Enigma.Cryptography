using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Enigma.Cryptography.Cli.Io;

/// <summary>
/// Resolves a command's input bytes from the CLI's shared sources — an <c>--in</c> file, an
/// inline <c>--value</c>/<c>--text</c> argument, or standard input — applying a fixed precedence:
/// file first, then inline, then stdin. Commands decode their inline arguments into bytes with
/// <see cref="FromText"/> / <see cref="FromEncoded"/> and pass the result as <c>inline</c>.
/// </summary>
public static class InputResolver
{
    /// <summary>
    /// Resolves input bytes. Precedence: <paramref name="filePath"/> when set (and not the
    /// stdin sentinel "-"), then <paramref name="inline"/>, then standard input.
    /// </summary>
    /// <param name="filePath">The <c>--in</c> value, or null/empty/"-" to skip the file source.</param>
    /// <param name="inline">Pre-decoded inline bytes, or null when no inline argument was given.</param>
    /// <param name="cancellationToken">Cancels a slow file/stdin read.</param>
    /// <returns>The resolved input bytes.</returns>
    public static async Task<byte[]> ResolveAsync(string? filePath, byte[]? inline, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(filePath) && filePath != "-")
            return await ReadFileAsync(filePath!, cancellationToken);

        if (inline is not null)
            return inline;

        return await ReadStandardInputAsync(cancellationToken);
    }

    /// <summary>Interprets an inline <c>--text</c> argument as UTF-8 bytes.</summary>
    /// <param name="text">The text to encode.</param>
    /// <returns>The UTF-8 bytes.</returns>
    public static byte[] FromText(string text) => Encoding.UTF8.GetBytes(text);

    /// <summary>Decodes an inline <c>--value</c> argument using the given encoding.</summary>
    /// <param name="value">The encoded value.</param>
    /// <param name="encoding">The encoding <paramref name="value"/> is expressed in.</param>
    /// <returns>The decoded bytes.</returns>
    public static byte[] FromEncoded(string value, OutputEncodingType encoding) =>
        OutputEncodingParser.CreateService(encoding).Decode(value);

    private static async Task<byte[]> ReadFileAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            return await File.ReadAllBytesAsync(path, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"Cannot read input file '{path}': {ex.Message}");
        }
    }

    private static async Task<byte[]> ReadStandardInputAsync(CancellationToken cancellationToken)
    {
        using Stream stdin = Console.OpenStandardInput();
        using MemoryStream buffer = new();
        await stdin.CopyToAsync(buffer, cancellationToken);
        return buffer.ToArray();
    }
}
