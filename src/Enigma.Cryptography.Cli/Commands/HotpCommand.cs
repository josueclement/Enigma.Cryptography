using System;
using System.CommandLine;
using System.Globalization;
using System.Threading.Tasks;
using Enigma.Cryptography.Hmac;
using Enigma.Cryptography.Otp;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>hotp</c> command group: RFC 4226 counter-based one-time passwords. <c>hotp generate</c>
/// emits the code for a given counter; <c>hotp verify</c> checks a supplied code against a counter
/// with an optional forward look-ahead <c>--window</c>, exiting with the cryptographic-failure code
/// when nothing matches. The secret is supplied encoded (<c>--secret-encoding</c>, default base32).
/// The library factory chain (HMAC → HOTP) is constructed directly here — no DI, per the FEATURE-003
/// plan — so the command doubles as a direct-usage reference.
/// </summary>
public static class HotpCommand
{
    // Stateless library factory chain — safe to share across invocations.
    private static readonly IHotpServiceFactory ServiceFactory = new HotpServiceFactory(new HmacServiceFactory());

    /// <summary>Builds the <c>hotp</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command hotp = new("hotp", "Counter-based one-time passwords (HOTP, RFC 4226).");
        hotp.Subcommands.Add(CreateGenerate());
        hotp.Subcommands.Add(CreateVerify());
        return hotp;
    }

    private static Command CreateGenerate()
    {
        Option<string> secretOption = OtpOptions.Secret();
        Option<string> secretEncodingOption = OtpOptions.SecretEncoding();
        Option<int> digitsOption = OtpOptions.Digits();
        Option<string> algoOption = OtpOptions.Algorithm();
        Option<long> counterOption = new("--counter", "-c")
        {
            Description = "Counter (moving factor). Must be non-negative.",
            Required = true
        };

        Command command = new("generate", "Generate the HOTP code for a counter.")
        {
            secretOption,
            secretEncodingOption,
            digitsOption,
            algoOption,
            counterOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                byte[] secret = OtpOptions.DecodeSecret(
                    parseResult.GetValue(secretOption)!, parseResult.GetValue(secretEncodingOption)!);
                int digits = parseResult.GetValue(digitsOption);
                OtpOptions.ValidateDigits(digits);
                OtpHashAlgorithm algorithm = OtpOptions.MapAlgorithm(parseResult.GetValue(algoOption)!);
                long counter = parseResult.GetValue(counterOption);
                if (counter < 0)
                    throw new UsageException("--counter must be non-negative.");

                IHotpService service = ServiceFactory.CreateHotpService(secret, digits, algorithm);
                Console.Out.WriteLine(service.Generate(counter));
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateVerify()
    {
        Option<string> secretOption = OtpOptions.Secret();
        Option<string> secretEncodingOption = OtpOptions.SecretEncoding();
        Option<int> digitsOption = OtpOptions.Digits();
        Option<string> algoOption = OtpOptions.Algorithm();
        Option<long> counterOption = new("--counter", "-c")
        {
            Description = "Counter (moving factor) to check from. Must be non-negative.",
            Required = true
        };
        Option<string> codeOption = new("--code")
        {
            Description = "The code to verify.",
            Required = true
        };
        Option<int> windowOption = new("--window", "-w")
        {
            Description = "Forward look-ahead: counters counter..counter+window are checked (default 0).",
            DefaultValueFactory = _ => 0
        };

        Command command = new("verify", "Verify an HOTP code against a counter (a non-match exits 1).")
        {
            secretOption,
            secretEncodingOption,
            digitsOption,
            algoOption,
            counterOption,
            codeOption,
            windowOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                byte[] secret = OtpOptions.DecodeSecret(
                    parseResult.GetValue(secretOption)!, parseResult.GetValue(secretEncodingOption)!);
                int digits = parseResult.GetValue(digitsOption);
                OtpOptions.ValidateDigits(digits);
                OtpHashAlgorithm algorithm = OtpOptions.MapAlgorithm(parseResult.GetValue(algoOption)!);
                long counter = parseResult.GetValue(counterOption);
                if (counter < 0)
                    throw new UsageException("--counter must be non-negative.");
                int window = parseResult.GetValue(windowOption);
                if (window < 0)
                    throw new UsageException("--window must be non-negative.");
                string code = parseResult.GetValue(codeOption)!.Trim();

                IHotpService service = ServiceFactory.CreateHotpService(secret, digits, algorithm);
                if (!service.Verify(code, counter, window, out long matchedCounter))
                    throw new InvalidCipherTextException("The code did not match any counter in the window.");

                Console.Out.WriteLine(string.Format(
                    CultureInfo.InvariantCulture, "Valid. Matched counter {0}.", matchedCounter));
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }
}
