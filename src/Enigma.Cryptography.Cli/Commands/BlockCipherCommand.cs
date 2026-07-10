using System;
using System.CommandLine;
using Enigma.Cryptography.BlockCiphers;
using Enigma.Cryptography.Cli.Io;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Paddings;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>block</c> subcommand group: block cipher <c>encrypt</c>/<c>decrypt</c> over the library's
/// 12 engines (AES, Serpent, Camellia, Twofish, Blowfish, DES, 3DES, CAST-128, IDEA, SEED, ARIA,
/// SM4) in ECB / CBC / SIC (CTR) / GCM modes. Key material is supplied encoded (<c>--key-encoding</c>,
/// default hex); the data payload flows through the shared <see cref="PayloadIo"/> plumbing. The
/// library factories are constructed directly here (no DI — see the FEATURE-003 plan), mirroring the
/// Desktop app's per-mode option decisions.
/// </summary>
public static class BlockCipherCommand
{
    // Stateless library factories — safe to share across invocations.
    private static readonly IBlockCipherEngineFactory EngineFactory = new BlockCipherEngineFactory();
    private static readonly IBlockCipherPaddingFactory PaddingFactory = new BlockCipherPaddingFactory();
    private static readonly IBlockCipherParametersFactory ParametersFactory = new BlockCipherParametersFactory();
    private static readonly IBlockCipherServiceFactory ServiceFactory = new BlockCipherServiceFactory();

    private static readonly string[] Algorithms =
        ["aes", "serpent", "camellia", "twofish", "blowfish", "des", "3des", "cast5", "idea", "seed", "aria", "sm4"];

    private static readonly string[] Modes = ["ecb", "cbc", "sic", "gcm"];

    private static readonly string[] Paddings = ["pkcs7", "iso7816", "iso10126", "x923"];

    /// <summary>Builds the <c>block</c> command with its <c>encrypt</c>/<c>decrypt</c> subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command block = new(
            "block",
            "Block cipher encryption/decryption (AES, Serpent, … in ECB/CBC/SIC/GCM modes).");
        block.Subcommands.Add(CreateOperation("encrypt", encrypt: true));
        block.Subcommands.Add(CreateOperation("decrypt", encrypt: false));
        return block;
    }

    private static Command CreateOperation(string name, bool encrypt)
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "Cipher algorithm: " + string.Join(", ", Algorithms) + ".",
            Required = true
        };
        algoOption.AcceptOnlyFromAmong(Algorithms);

        Option<string> modeOption = new("--mode", "-m")
        {
            Description = "Mode of operation: ecb, cbc, sic (CTR), or gcm.",
            Required = true
        };
        modeOption.AcceptOnlyFromAmong(Modes);

        Option<string> paddingOption = new("--padding")
        {
            Description = "Padding for ecb/cbc: pkcs7, iso7816, iso10126, or x923 (default pkcs7). Ignored for sic/gcm.",
            DefaultValueFactory = _ => "pkcs7"
        };
        paddingOption.AcceptOnlyFromAmong(Paddings);

        Option<string> keyOption = new("--key", "-k")
        {
            Description = "Secret key, encoded per --key-encoding.",
            Required = true
        };

        Option<string?> ivOption = new("--iv", "--nonce")
        {
            Description = "IV (cbc) / nonce (sic, gcm), encoded per --key-encoding. Required for every mode except ecb."
        };

        Option<string> keyEncodingOption = new("--key-encoding")
        {
            Description = "Encoding of --key, --iv/--nonce and --aad: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        keyEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Option<int> macSizeOption = new("--mac-size")
        {
            Description = "GCM authentication tag size in bits (default 128). Ignored for other modes.",
            DefaultValueFactory = _ => 128
        };

        Option<string?> aadOption = new("--aad")
        {
            Description = "GCM additional authenticated data, encoded per --key-encoding. Ignored for other modes."
        };

        PayloadIo payload = new();

        Command command = new(
            name,
            encrypt ? "Encrypt data with a block cipher." : "Decrypt data with a block cipher.")
        {
            algoOption,
            modeOption,
            paddingOption,
            keyOption,
            ivOption,
            keyEncodingOption,
            macSizeOption,
            aadOption
        };
        payload.AddTo(command);

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string algo = parseResult.GetValue(algoOption)!;
                string mode = parseResult.GetValue(modeOption)!;
                string padding = parseResult.GetValue(paddingOption)!;
                OutputEncodingType keyEncoding = OutputEncodingParser.Parse(parseResult.GetValue(keyEncodingOption)!);
                byte[] key = InputResolver.FromEncoded(parseResult.GetValue(keyOption)!, keyEncoding);
                string? ivText = parseResult.GetValue(ivOption);
                int macSize = parseResult.GetValue(macSizeOption);
                string? aadText = parseResult.GetValue(aadOption);

                bool needsIv = mode != "ecb";
                CommandValidation.RequiredWhen(needsIv, ivText, "--iv/--nonce", $"for {mode} mode");

                if (mode == "gcm" && !GcmMacSize.IsValid(macSize))
                    throw new UsageException(GcmMacSize.RangeDescription);

                byte[] iv = needsIv ? InputResolver.FromEncoded(ivText!, keyEncoding) : [];
                byte[] aad = mode == "gcm" && !string.IsNullOrEmpty(aadText)
                    ? InputResolver.FromEncoded(aadText!, keyEncoding)
                    : [];

                IBlockCipherService service = BuildService(mode, algo, padding);
                ICipherParameters parameters = BuildParameters(mode, key, iv, aad, macSize);

                PayloadIo.CipherOperation operation = encrypt
                    ? (i, o, p, c) => service.EncryptAsync(i, o, parameters, p, c)
                    : (i, o, p, c) => service.DecryptAsync(i, o, parameters, p, c);

                await payload.RunAsync(parseResult, operation, ct);
            }, cancellationToken));

        return command;
    }

    private static IBlockCipherService BuildService(string mode, string algo, string padding)
    {
        Func<IBlockCipher> engine = EngineFor(algo);
        Func<IBlockCipherPadding> pad = PaddingFor(padding);

        return mode switch
        {
            "ecb" => ServiceFactory.CreateEcbService(engine, pad),
            "cbc" => ServiceFactory.CreateCbcService(engine, pad),
            "sic" => ServiceFactory.CreateSicService(engine),
            "gcm" => ServiceFactory.CreateGcmService(engine),
            _ => throw new UsageException($"Unknown mode '{mode}'.")
        };
    }

    private static ICipherParameters BuildParameters(string mode, byte[] key, byte[] iv, byte[] aad, int macSize)
        => mode switch
        {
            "ecb" => ParametersFactory.CreateEcbParameters(key),
            "cbc" => ParametersFactory.CreateCbcParameters(key, iv),
            "sic" => ParametersFactory.CreateSicParameters(key, iv),
            "gcm" => aad.Length > 0
                ? ParametersFactory.CreateGcmParameters(key, iv, aad, macSize)
                : ParametersFactory.CreateGcmParameters(key, iv, macSize),
            _ => throw new UsageException($"Unknown mode '{mode}'.")
        };

    private static Func<IBlockCipher> EngineFor(string algo) => algo switch
    {
        "aes" => EngineFactory.CreateAesEngine,
        "serpent" => EngineFactory.CreateSerpentEngine,
        "camellia" => EngineFactory.CreateCamelliaEngine,
        "twofish" => EngineFactory.CreateTwofishEngine,
        "blowfish" => EngineFactory.CreateBlowfishEngine,
        "des" => EngineFactory.CreateDesEngine,
        "3des" => EngineFactory.CreateTripleDesEngine,
        "cast5" => EngineFactory.CreateCast5Engine,
        "idea" => EngineFactory.CreateIdeaEngine,
        "seed" => EngineFactory.CreateSeedEngine,
        "aria" => EngineFactory.CreateAriaEngine,
        "sm4" => EngineFactory.CreateSm4Engine,
        _ => throw new UsageException($"Unknown algorithm '{algo}'.")
    };

    private static Func<IBlockCipherPadding> PaddingFor(string padding) => padding switch
    {
        "pkcs7" => PaddingFactory.CreatePkcs7Padding,
        "iso7816" => PaddingFactory.CreateIso7816Padding,
        "iso10126" => PaddingFactory.CreateIso10126Padding,
        "x923" => PaddingFactory.CreateX923Padding,
        _ => throw new UsageException($"Unknown padding '{padding}'.")
    };
}
