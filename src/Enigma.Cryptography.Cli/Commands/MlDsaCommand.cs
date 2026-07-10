using System;
using System.CommandLine;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.PQC;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>mldsa</c> command group: post-quantum ML-DSA (module-lattice digital signatures) key
/// generation, signing, and verification over the library's PQC module. <c>mldsa keygen</c> writes a PEM
/// key pair (the private key optionally encrypted with <c>--key-password</c>, AES-256-CBC);
/// <c>mldsa sign</c> signs a message (optionally with <c>--deterministic</c> signing); <c>mldsa verify</c>
/// checks a signature against the data, exiting 1 on a mismatch. Every subcommand takes a <c>--level</c>
/// (44 / 65 / 87) because the library builds a service per security level — the level used to sign or
/// verify must match the one used to generate the key. Keys flow through <see cref="PqcKeyIo"/>; message
/// bytes through the shared <see cref="PqcMessageIo"/> plumbing. The library factory is constructed
/// directly here (no DI — see the FEATURE-003 plan), mirroring the Desktop app's PQC page decisions.
/// </summary>
public static class MlDsaCommand
{
    // Stateless library factory — safe to share across invocations.
    private static readonly IMLDsaServiceFactory ServiceFactory = new MLDsaServiceFactory();

    private static readonly string[] Levels = ["44", "65", "87"];

    private static readonly string[] SignatureEncodings = ["hex", "base64"];

    /// <summary>Builds the <c>mldsa</c> command with its three subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command mldsa = new(
            "mldsa",
            "ML-DSA (post-quantum module-lattice signatures) key generation, sign, and verify.");
        mldsa.Subcommands.Add(CreateKeygen());
        mldsa.Subcommands.Add(CreateSign());
        mldsa.Subcommands.Add(CreateVerify());
        return mldsa;
    }

    private static Command CreateKeygen()
    {
        Option<string> levelOption = LevelOption();
        Option<string?> publicOutOption = PqcKeyIo.PublicOutOption();
        Option<string?> privateOutOption = PqcKeyIo.PrivateOutOption();
        Option<string?> keyPasswordOption = PqcKeyIo.SaveKeyPasswordOption();

        Command command = new("keygen", "Generate an ML-DSA key pair and write the keys as PEM.")
        {
            levelOption,
            publicOutOption,
            privateOutOption,
            keyPasswordOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                IMLDsaService service = CreateService(parseResult.GetValue(levelOption)!, deterministic: false);
                AsymmetricCipherKeyPair keyPair = service.GenerateKeyPair();

                PqcKeyIo.WriteKeyPair(
                    keyPair,
                    parseResult.GetValue(publicOutOption),
                    parseResult.GetValue(privateOutOption),
                    parseResult.GetValue(keyPasswordOption));

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateSign()
    {
        Option<string> levelOption = LevelOption();
        Option<string> privateKeyOption = PqcKeyIo.PrivateKeyOption();
        Option<string?> keyPasswordOption = PqcKeyIo.KeyPasswordOption();
        Option<bool> deterministicOption = new("--deterministic")
        {
            Description = "Sign deterministically (no per-signature randomness)."
        };
        PqcMessageIo io = new();

        Command command = new("sign", "Sign data with an ML-DSA private key.")
        {
            levelOption,
            privateKeyOption,
            keyPasswordOption,
            deterministicOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter privateKey = PqcKeyIo.LoadPrivateKey(
                    parseResult.GetValue(privateKeyOption)!, parseResult.GetValue(keyPasswordOption));
                IMLDsaService service = CreateService(
                    parseResult.GetValue(levelOption)!, parseResult.GetValue(deterministicOption));
                await io.RunAsync(parseResult, data => service.Sign(data, privateKey), ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateVerify()
    {
        Option<string> levelOption = LevelOption();
        Option<string> publicKeyOption = PqcKeyIo.PublicKeyOption();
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

        PqcMessageIo io = new();

        Command command = new("verify", "Verify an ML-DSA signature against data (a non-match exits 1).")
        {
            levelOption,
            publicKeyOption,
            signatureOption,
            signatureEncodingOption,
            signatureFileOption
        };
        io.AddInputTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                AsymmetricKeyParameter publicKey = PqcKeyIo.LoadPublicKey(parseResult.GetValue(publicKeyOption)!);

                byte[] signature = await ResolveSignatureAsync(
                    parseResult.GetValue(signatureOption),
                    parseResult.GetValue(signatureEncodingOption)!,
                    parseResult.GetValue(signatureFileOption),
                    ct);

                byte[] data = await io.ResolveInputAsync(parseResult, ct);

                IMLDsaService service = CreateService(parseResult.GetValue(levelOption)!, deterministic: false);
                if (!service.Verify(data, signature, publicKey))
                    throw new InvalidCipherTextException("The signature does not match the data.");

                Console.Out.WriteLine("Valid. The signature matches the data.");
            }, cancellationToken));

        return command;
    }

    // --- Helpers ---

    private static Option<string> LevelOption()
    {
        Option<string> levelOption = new("--level", "-l")
        {
            Description = "ML-DSA security level: 44, 65, or 87 (default 65). Must match the key's level.",
            DefaultValueFactory = _ => "65"
        };
        levelOption.AcceptOnlyFromAmong(Levels);
        return levelOption;
    }

    private static IMLDsaService CreateService(string level, bool deterministic) => level switch
    {
        "44" => ServiceFactory.CreateDsa44Service(deterministic),
        "65" => ServiceFactory.CreateDsa65Service(deterministic),
        "87" => ServiceFactory.CreateDsa87Service(deterministic),
        _ => throw new UsageException($"Unknown ML-DSA level '{level}'. Expected 44, 65, or 87.")
    };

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
}
