using System;
using System.CommandLine;
using System.Text;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.KDF;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>kdf</c> subcommand group: password-based key derivation via <c>pbkdf2</c> and <c>argon2</c>.
/// Both derive a fixed-length key from a password and salt; PBKDF2 takes an iteration count, Argon2 adds
/// the memory-hard cost parameters (iterations, parallelism, memory, variant, version). Common I/O
/// (password, salt, size, output) flows through the shared <see cref="KdfIo"/> options; defaults mirror
/// the Desktop app's KDF page. The library factories are constructed directly here (no DI — see the
/// FEATURE-003 plan).
/// </summary>
public static class KdfCommand
{
    // Stateless library factories — safe to share across invocations.
    private static readonly IPbkdf2ServiceFactory Pbkdf2Factory = new Pbkdf2ServiceFactory();
    private static readonly IArgon2ServiceFactory Argon2Factory = new Argon2ServiceFactory();

    private static readonly string[] Argon2Variants = ["argon2d", "argon2i", "argon2id"];

    private static readonly string[] Argon2Versions = ["1.0", "1.3"];

    /// <summary>Builds the <c>kdf</c> command with its <c>pbkdf2</c> and <c>argon2</c> subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command kdf = new(
            "kdf",
            "Password-based key derivation (PBKDF2, Argon2).");
        kdf.Subcommands.Add(CreatePbkdf2());
        kdf.Subcommands.Add(CreateArgon2());
        return kdf;
    }

    private static Command CreatePbkdf2()
    {
        Option<int> iterationsOption = new("--iterations", "-i")
        {
            Description = "Iteration count (default 600000, OWASP 2023 recommendation).",
            DefaultValueFactory = _ => 600_000
        };

        KdfIo io = new();

        Command command = new("pbkdf2", "Derive a key with PBKDF2 (HMAC-SHA1).")
        {
            iterationsOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                int iterations = parseResult.GetValue(iterationsOption);
                if (iterations <= 0)
                    throw new UsageException("--iterations must be greater than zero.");

                IPbkdf2Service service = Pbkdf2Factory.CreatePbkdf2Service();

                await io.RunAsync(
                    parseResult,
                    (password, salt, size) => service.GenerateKey(size, password, salt, iterations),
                    ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateArgon2()
    {
        Option<int> iterationsOption = new("--iterations", "-i")
        {
            Description = "Iteration count / time cost (default 10).",
            DefaultValueFactory = _ => 10
        };

        Option<int> parallelismOption = new("--parallelism")
        {
            Description = "Degree of parallelism (default 4).",
            DefaultValueFactory = _ => 4
        };

        Option<int> memoryOption = new("--memory-pow2")
        {
            Description = "Memory cost as a power-of-two exponent (16 -> 64 MiB). Default 16.",
            DefaultValueFactory = _ => 16
        };

        Option<string> variantOption = new("--variant")
        {
            Description = "Argon2 variant: argon2d, argon2i, or argon2id (default argon2id).",
            DefaultValueFactory = _ => "argon2id"
        };
        variantOption.AcceptOnlyFromAmong(Argon2Variants);

        Option<string> versionOption = new("--argon2-version")
        {
            Description = "Argon2 version: 1.0 or 1.3 (default 1.3).",
            DefaultValueFactory = _ => "1.3"
        };
        versionOption.AcceptOnlyFromAmong(Argon2Versions);

        KdfIo io = new();

        Command command = new("argon2", "Derive a key with Argon2 (memory-hard).")
        {
            iterationsOption,
            parallelismOption,
            memoryOption,
            variantOption,
            versionOption
        };
        io.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                int iterations = parseResult.GetValue(iterationsOption);
                int parallelism = parseResult.GetValue(parallelismOption);
                int memoryPowOfTwo = parseResult.GetValue(memoryOption);
                Argon2Variant variant = VariantFor(parseResult.GetValue(variantOption)!);
                Argon2Version version = VersionFor(parseResult.GetValue(versionOption)!);

                if (iterations <= 0)
                    throw new UsageException("--iterations must be greater than zero.");
                if (parallelism <= 0)
                    throw new UsageException("--parallelism must be greater than zero.");
                if (memoryPowOfTwo <= 0)
                    throw new UsageException("--memory-pow2 must be greater than zero.");

                IArgon2Service service = Argon2Factory.CreateArgon2Service();

                await io.RunAsync(
                    parseResult,
                    (password, salt, size) =>
                    {
                        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
                        try
                        {
                            return service.GenerateKey(
                                size, passwordBytes, salt, iterations, parallelism, memoryPowOfTwo, variant, version);
                        }
                        finally
                        {
                            Array.Clear(passwordBytes, 0, passwordBytes.Length);
                        }
                    },
                    ct);
            }, cancellationToken));

        return command;
    }

    // Token -> Argon2 variant.
    private static Argon2Variant VariantFor(string variant) => variant switch
    {
        "argon2d" => Argon2Variant.Argon2d,
        "argon2i" => Argon2Variant.Argon2i,
        "argon2id" => Argon2Variant.Argon2id,
        _ => throw new UsageException($"Unknown Argon2 variant '{variant}'.")
    };

    // Token -> Argon2 version.
    private static Argon2Version VersionFor(string version) => version switch
    {
        "1.0" => Argon2Version.Version10,
        "1.3" => Argon2Version.Version13,
        _ => throw new UsageException($"Unknown Argon2 version '{version}'.")
    };
}
