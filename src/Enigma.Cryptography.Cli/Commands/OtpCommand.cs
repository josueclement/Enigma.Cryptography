using System;
using System.CommandLine;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.Otp;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>otp</c> command group: shared-secret and <c>otpauth://totp/</c> provisioning helpers.
/// <c>otp secret</c> generates a fresh random secret; <c>otp uri</c> builds a provisioning URI from a
/// secret and account metadata; <c>otp parse</c> reads a provisioning URI (from <c>--uri</c> or stdin)
/// and prints its fields. Provisioning URIs are TOTP-only. <see cref="OtpProvisioning"/> is used
/// statically here, per the FEATURE-003 plan.
/// </summary>
public static class OtpCommand
{
    private const int MinSecretBytes = 16;

    /// <summary>Builds the <c>otp</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command otp = new("otp", "OTP secret generation and otpauth:// provisioning URIs.");
        otp.Subcommands.Add(CreateSecret());
        otp.Subcommands.Add(CreateUri());
        otp.Subcommands.Add(CreateParse());
        return otp;
    }

    private static Command CreateSecret()
    {
        Option<int> sizeOption = new("--size", "-s")
        {
            Description = "Number of random secret bytes. Must be at least 16 (default 20, 160-bit).",
            DefaultValueFactory = _ => 20
        };
        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex, base64, or base32 (default base32).",
            DefaultValueFactory = _ => "base32"
        };
        encodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);
        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write the raw secret bytes to this file instead of encoded text on stdout."
        };

        Command command = new("secret", "Generate a random OTP secret.")
        {
            sizeOption,
            encodingOption,
            outOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(ct =>
            {
                int size = parseResult.GetValue(sizeOption);
                if (size < MinSecretBytes)
                    throw new UsageException($"--size must be at least {MinSecretBytes}.");

                OutputEncodingType encoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);
                string? outPath = parseResult.GetValue(outOption);

                byte[] secret = OtpProvisioning.GenerateSecret(size);
                return OutputWriter.WriteAsync(secret, outPath, encoding, ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateUri()
    {
        Option<string> secretOption = OtpOptions.Secret();
        Option<string> secretEncodingOption = OtpOptions.SecretEncoding();
        Option<string?> issuerOption = new("--issuer", "-i")
        {
            Description = "Issuer (service name); optional but recommended."
        };
        Option<string> accountOption = new("--account")
        {
            Description = "Account name (e.g. the user's login or email).",
            Required = true
        };
        Option<int> digitsOption = OtpOptions.Digits();
        Option<int> periodOption = new("--period", "-p")
        {
            Description = "Time step in seconds. Must be greater than zero (default 30).",
            DefaultValueFactory = _ => 30
        };
        Option<string> algoOption = OtpOptions.Algorithm();

        Command command = new("uri", "Build an otpauth://totp/ provisioning URI.")
        {
            secretOption,
            secretEncodingOption,
            issuerOption,
            accountOption,
            digitsOption,
            periodOption,
            algoOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                byte[] secret = OtpOptions.DecodeSecret(
                    parseResult.GetValue(secretOption)!, parseResult.GetValue(secretEncodingOption)!);
                string? issuer = parseResult.GetValue(issuerOption);
                string account = parseResult.GetValue(accountOption)!;
                int digits = parseResult.GetValue(digitsOption);
                OtpOptions.ValidateDigits(digits);
                int period = parseResult.GetValue(periodOption);
                if (period <= 0)
                    throw new UsageException("--period must be greater than zero.");
                OtpHashAlgorithm algorithm = OtpOptions.MapAlgorithm(parseResult.GetValue(algoOption)!);

                string uri = OtpProvisioning.BuildUri(issuer ?? string.Empty, account, secret, digits, period, algorithm);
                Console.Out.WriteLine(uri);
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateParse()
    {
        Option<string?> uriOption = new("--uri", "-u")
        {
            Description = "The otpauth:// URI to parse. Read from stdin when omitted."
        };
        Option<string> secretEncodingOption = new("--secret-encoding")
        {
            Description = "Encoding used to display the secret: hex, base64, or base32 (default base32).",
            DefaultValueFactory = _ => "base32"
        };
        secretEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Command command = new("parse", "Parse an otpauth:// provisioning URI and print its fields.")
        {
            uriOption,
            secretEncodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string uri = await ResolveUriAsync(parseResult.GetValue(uriOption), ct);
                OutputEncodingType secretEncoding = OutputEncodingParser.Parse(parseResult.GetValue(secretEncodingOption)!);

                OtpAuthParameters parameters = OtpProvisioning.ParseUri(uri);
                string secret = OutputEncodingParser.CreateService(secretEncoding).Encode(parameters.Secret);

                Console.Out.WriteLine("type: totp");
                Console.Out.WriteLine($"issuer: {parameters.Issuer ?? "(none)"}");
                Console.Out.WriteLine($"account: {parameters.AccountName}");
                Console.Out.WriteLine($"algorithm: {OtpOptions.AlgorithmToken(parameters.Algorithm)}");
                Console.Out.WriteLine(string.Format(CultureInfo.InvariantCulture, "digits: {0}", parameters.Digits));
                Console.Out.WriteLine(string.Format(CultureInfo.InvariantCulture, "period: {0}", parameters.PeriodSeconds));
                Console.Out.WriteLine($"secret: {secret}");
            }, cancellationToken));

        return command;
    }

    private static async Task<string> ResolveUriAsync(string? inlineUri, CancellationToken cancellationToken)
    {
        string uri = inlineUri ?? await Console.In.ReadToEndAsync(cancellationToken);
        uri = uri.Trim();
        if (uri.Length == 0)
            throw new UsageException("Provide an otpauth:// URI via --uri or on stdin.");

        return uri;
    }
}
