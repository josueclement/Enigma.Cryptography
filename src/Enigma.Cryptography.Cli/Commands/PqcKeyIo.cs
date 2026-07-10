using System;
using System.CommandLine;
using System.IO;
using Enigma.Cryptography.Utils;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The PEM key plumbing shared by the two post-quantum command groups (<c>mldsa</c> and <c>mlkem</c>):
/// building the <c>--public-key</c>/<c>--private-key</c>/<c>--key-password</c> options, loading a public
/// or private key from a PEM file, and writing a freshly generated key pair (public unencrypted, private
/// optionally encrypted with a password, AES-256-CBC) to files or standard output. ML-DSA and ML-KEM keys
/// serialize through the same <see cref="PemUtils"/> path as RSA, so the handling here mirrors the
/// <see cref="RsaCommand"/> key helpers. The library is composed directly by the callers (no DI — see the
/// FEATURE-003 plan).
/// </summary>
internal static class PqcKeyIo
{
    /// <summary>Builds a required <c>--public-key</c>/<c>-k</c> option for a PEM public key.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string> PublicKeyOption() => new("--public-key", "-k")
    {
        Description = "Path to the PEM file holding the public key.",
        Required = true
    };

    /// <summary>Builds a required <c>--private-key</c>/<c>-k</c> option for a PEM private key.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string> PrivateKeyOption() => new("--private-key", "-k")
    {
        Description = "Path to the PEM file holding the private key.",
        Required = true
    };

    /// <summary>Builds the optional <c>--key-password</c> option used to decrypt an encrypted private key.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string?> KeyPasswordOption() => new("--key-password")
    {
        Description = "Password for an encrypted private-key PEM. Omit for an unencrypted key."
    };

    /// <summary>Builds the optional <c>--public-out</c> option for a keygen command.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string?> PublicOutOption() => new("--public-out")
    {
        Description = "Write the public key PEM to this file (default: standard output)."
    };

    /// <summary>Builds the optional <c>--private-out</c> option for a keygen command.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string?> PrivateOutOption() => new("--private-out")
    {
        Description = "Write the private key PEM to this file (default: standard output)."
    };

    /// <summary>Builds the optional <c>--key-password</c> option used to encrypt a private key on keygen.</summary>
    /// <returns>The configured option.</returns>
    public static Option<string?> SaveKeyPasswordOption() => new("--key-password")
    {
        Description = "Encrypt the private key PEM with this password (AES-256-CBC). Omit for an unencrypted key."
    };

    /// <summary>Loads a public key from a PEM file, rejecting a file that instead holds a private key.</summary>
    /// <param name="path">The PEM file path.</param>
    /// <returns>The loaded public key.</returns>
    /// <exception cref="UsageException">The file is unreadable or contains a private key.</exception>
    public static AsymmetricKeyParameter LoadPublicKey(string path)
    {
        using Stream input = OpenKeyFile(path);
        AsymmetricKeyParameter key = PemUtils.LoadKey(input);
        if (key.IsPrivate)
            throw new UsageException($"The PEM file '{path}' contains a private key, not a public key.");
        return key;
    }

    /// <summary>Loads a private key from a PEM file, decrypting with <paramref name="password"/> when set.</summary>
    /// <param name="path">The PEM file path.</param>
    /// <param name="password">The decryption password, or null/empty for an unencrypted key.</param>
    /// <returns>The loaded private key.</returns>
    /// <exception cref="UsageException">The file is unreadable.</exception>
    public static AsymmetricKeyParameter LoadPrivateKey(string path, string? password)
    {
        using Stream input = OpenKeyFile(path);
        return PemUtils.LoadPrivateKey(input, password ?? "");
    }

    /// <summary>
    /// Writes a generated key pair as PEM: the public key always unencrypted, the private key encrypted
    /// with <paramref name="keyPassword"/> when one is given. Each key goes to its own file, or to standard
    /// output when its path is null/empty/"-" (a shared stdout stream is reused so both keys can print).
    /// </summary>
    /// <param name="keyPair">The key pair to persist.</param>
    /// <param name="publicOut">The public-key file path, or null/empty/"-" for stdout.</param>
    /// <param name="privateOut">The private-key file path, or null/empty/"-" for stdout.</param>
    /// <param name="keyPassword">The private-key encryption password, or null/empty for no encryption.</param>
    public static void WriteKeyPair(
        AsymmetricCipherKeyPair keyPair, string? publicOut, string? privateOut, string? keyPassword)
    {
        Stream? stdout = null;
        try
        {
            WriteKey(publicOut, ref stdout, s => PemUtils.SaveKey(keyPair.Public, s), "public");
            WriteKey(privateOut, ref stdout, s =>
            {
                if (string.IsNullOrEmpty(keyPassword))
                    PemUtils.SaveKey(keyPair.Private, s);
                else
                    PemUtils.SavePrivateKey(keyPair.Private, s, keyPassword!);
            }, "private");
            stdout?.Flush();
        }
        finally
        {
            stdout?.Dispose();
        }
    }

    private static Stream OpenKeyFile(string path)
    {
        try
        {
            return File.OpenRead(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"Cannot read key file '{path}': {ex.Message}");
        }
    }

    private static void WriteKey(string? path, ref Stream? stdout, Action<Stream> write, string label)
    {
        if (!string.IsNullOrEmpty(path) && path != "-")
        {
            try
            {
                using Stream fs = File.Create(path);
                write(fs);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot write {label} key file '{path}': {ex.Message}");
            }

            return;
        }

        stdout ??= Console.OpenStandardOutput();
        write(stdout);
    }
}
