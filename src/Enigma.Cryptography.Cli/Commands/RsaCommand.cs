using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.Utils;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>rsa</c> command group: RSA key generation, PKCS#1 encrypt/decrypt, and sign/verify over the
/// library's PublicKey module. <c>rsa keygen</c> writes a PEM key pair (the private key optionally
/// encrypted with <c>--key-password</c>, AES-256-CBC); <c>encrypt</c>/<c>decrypt</c> transform a single
/// small block with a PEM key; <c>sign</c>/<c>verify</c> use a selectable signature algorithm
/// (SHA-1/256/384/512withRSA), with a non-matching signature exiting 1. Keys are read/written as PEM via
/// <see cref="PemUtils"/>; message bytes flow through the shared <see cref="RsaMessageIo"/> plumbing. The
/// library factory is constructed directly here (no DI — see the FEATURE-003 plan), mirroring the Desktop
/// app's Keys/RSA page decisions.
/// </summary>
public static class RsaCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IPublicKeyServiceFactory ServiceFactory = new PublicKeyServiceFactory();

    private const int MinKeySizeBits = 512;

    private static readonly string[] SignerAlgorithms = ["sha1", "sha256", "sha384", "sha512"];

    private static readonly string[] SignatureEncodings = ["hex", "base64"];

    /// <summary>Builds the <c>rsa</c> command with its five subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command rsa = new(
            "rsa",
            "RSA key generation, PKCS#1 encrypt/decrypt, and sign/verify.");
        rsa.Subcommands.Add(CreateKeygen());
        rsa.Subcommands.Add(CreateEncrypt());
        rsa.Subcommands.Add(CreateDecrypt());
        rsa.Subcommands.Add(CreateSign());
        rsa.Subcommands.Add(CreateVerify());
        return rsa;
    }

    private static Command CreateKeygen()
    {
        Option<int> sizeOption = new("--size", "-s")
        {
            Description = $"RSA key size in bits (default 2048, minimum {MinKeySizeBits}).",
            DefaultValueFactory = _ => 2048
        };
        Option<string?> publicOutOption = new("--public-out")
        {
            Description = "Write the public key PEM to this file (default: standard output)."
        };
        Option<string?> privateOutOption = new("--private-out")
        {
            Description = "Write the private key PEM to this file (default: standard output)."
        };
        Option<string?> keyPasswordOption = new("--key-password")
        {
            Description = "Encrypt the private key PEM with this password (AES-256-CBC). Omit for an unencrypted key."
        };

        Command command = new("keygen", "Generate an RSA key pair and write the keys as PEM.")
        {
            sizeOption,
            publicOutOption,
            privateOutOption,
            keyPasswordOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                int size = parseResult.GetValue(sizeOption);
                if (size < MinKeySizeBits)
                    throw new UsageException($"--size must be at least {MinKeySizeBits} bits.");

                string? publicOut = parseResult.GetValue(publicOutOption);
                string? privateOut = parseResult.GetValue(privateOutOption);
                string? keyPassword = parseResult.GetValue(keyPasswordOption);

                AsymmetricCipherKeyPair keyPair = ServiceFactory.CreateRsaService().GenerateKeyPair(size);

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

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateEncrypt()
    {
        Option<string> publicKeyOption = PublicKeyOption();
        RsaMessageIo io = new();

        Command command = new("encrypt", "Encrypt a single block with an RSA public key (PKCS#1).")
        {
            publicKeyOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter publicKey = LoadPublicKey(parseResult.GetValue(publicKeyOption)!);
                IPublicKeyService service = ServiceFactory.CreateRsaService();
                await io.RunAsync(parseResult, data => service.Encrypt(data, publicKey), ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateDecrypt()
    {
        Option<string> privateKeyOption = PrivateKeyOption();
        Option<string?> keyPasswordOption = KeyPasswordOption();
        RsaMessageIo io = new();

        Command command = new("decrypt", "Decrypt a single block with an RSA private key (PKCS#1).")
        {
            privateKeyOption,
            keyPasswordOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter privateKey = LoadPrivateKey(
                    parseResult.GetValue(privateKeyOption)!, parseResult.GetValue(keyPasswordOption));
                IPublicKeyService service = ServiceFactory.CreateRsaService();
                await io.RunAsync(parseResult, cipher => service.Decrypt(cipher, privateKey), ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateSign()
    {
        Option<string> privateKeyOption = PrivateKeyOption();
        Option<string?> keyPasswordOption = KeyPasswordOption();
        Option<string> algoOption = SignerAlgorithmOption();
        RsaMessageIo io = new();

        Command command = new("sign", "Sign data with an RSA private key.")
        {
            privateKeyOption,
            keyPasswordOption,
            algoOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter privateKey = LoadPrivateKey(
                    parseResult.GetValue(privateKeyOption)!, parseResult.GetValue(keyPasswordOption));
                string signerAlgorithm = SignerAlgorithmFor(parseResult.GetValue(algoOption)!);
                IPublicKeyService service = ServiceFactory.CreateRsaService(signerAlgorithm);
                await io.RunAsync(parseResult, data => service.Sign(data, privateKey), ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateVerify()
    {
        Option<string> publicKeyOption = PublicKeyOption();
        Option<string> algoOption = SignerAlgorithmOption();
        Option<string?> signatureOption = new("--signature")
        {
            Description = "The signature to verify, encoded per --signature-encoding (or use --signature-file)."
        };
        Option<string> signatureEncodingOption = new("--signature-encoding")
        {
            Description = "Encoding of --signature: hex or base64 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        signatureEncodingOption.AcceptOnlyFromAmong(SignatureEncodings);
        Option<string?> signatureFileOption = new("--signature-file")
        {
            Description = "Read the raw signature bytes from this file (mutually exclusive with --signature)."
        };

        RsaMessageIo io = new();

        Command command = new("verify", "Verify an RSA signature against data (a non-match exits 1).")
        {
            publicKeyOption,
            algoOption,
            signatureOption,
            signatureEncodingOption,
            signatureFileOption
        };
        io.AddInputTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter publicKey = LoadPublicKey(parseResult.GetValue(publicKeyOption)!);
                string signerAlgorithm = SignerAlgorithmFor(parseResult.GetValue(algoOption)!);

                byte[] signature = await ResolveSignatureAsync(
                    parseResult.GetValue(signatureOption),
                    parseResult.GetValue(signatureEncodingOption)!,
                    parseResult.GetValue(signatureFileOption),
                    ct);

                byte[] data = await io.ResolveInputAsync(parseResult, ct);

                IPublicKeyService service = ServiceFactory.CreateRsaService(signerAlgorithm);
                if (!service.Verify(data, signature, publicKey))
                    throw new InvalidCipherTextException("The signature does not match the data.");

                Console.Out.WriteLine("Valid. The signature matches the data.");
            }, cancellationToken));

        return command;
    }

    // --- Shared options ---

    private static Option<string> PublicKeyOption() => new("--public-key", "-k")
    {
        Description = "Path to the PEM file holding the RSA public key.",
        Required = true
    };

    private static Option<string> PrivateKeyOption() => new("--private-key", "-k")
    {
        Description = "Path to the PEM file holding the RSA private key.",
        Required = true
    };

    private static Option<string?> KeyPasswordOption() => new("--key-password")
    {
        Description = "Password for an encrypted private-key PEM. Omit for an unencrypted key."
    };

    private static Option<string> SignerAlgorithmOption()
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "Signature algorithm: sha1, sha256, sha384, or sha512 (default sha256).",
            DefaultValueFactory = _ => "sha256"
        };
        algoOption.AcceptOnlyFromAmong(SignerAlgorithms);
        return algoOption;
    }

    // --- Helpers ---

    private static string SignerAlgorithmFor(string token) => token switch
    {
        "sha1" => SignatureAlgorithms.Sha1WithRsa,
        "sha256" => SignatureAlgorithms.Sha256WithRsa,
        "sha384" => SignatureAlgorithms.Sha384WithRsa,
        "sha512" => SignatureAlgorithms.Sha512WithRsa,
        _ => throw new UsageException($"Unknown signature algorithm '{token}'.")
    };

    private static AsymmetricKeyParameter LoadPublicKey(string path)
    {
        using Stream input = OpenKeyFile(path);
        AsymmetricKeyParameter key = PemUtils.LoadKey(input);
        if (key.IsPrivate)
            throw new UsageException($"The PEM file '{path}' contains a private key, not a public key.");
        return key;
    }

    private static AsymmetricKeyParameter LoadPrivateKey(string path, string? password)
    {
        using Stream input = OpenKeyFile(path);
        return PemUtils.LoadPrivateKey(input, password ?? "");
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

    private static async Task<byte[]> ResolveSignatureAsync(
        string? signature, string signatureEncoding, string? signatureFile, CancellationToken cancellationToken)
    {
        CommandValidation.MutuallyExclusive(
            ("--signature", signature is not null), ("--signature-file", signatureFile is not null));

        if (!string.IsNullOrEmpty(signatureFile))
        {
            try
            {
                return await File.ReadAllBytesAsync(signatureFile!, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot read signature file '{signatureFile}': {ex.Message}");
            }
        }

        if (!string.IsNullOrEmpty(signature))
            return InputResolver.FromEncoded(signature!, OutputEncodingParser.Parse(signatureEncoding));

        throw new UsageException("Provide a signature via --signature or --signature-file.");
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
