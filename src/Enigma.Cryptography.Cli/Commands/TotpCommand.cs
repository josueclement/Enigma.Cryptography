using System;
using System.CommandLine;
using System.Globalization;
using System.Threading.Tasks;
using Enigma.Cryptography.Hmac;
using Enigma.Cryptography.Otp;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>totp</c> command group: RFC 6238 time-based one-time passwords. <c>totp generate</c> emits
/// the code for the current time step; <c>totp verify</c> checks a code within a symmetric drift
/// <c>--window</c> (exiting with the cryptographic-failure code when nothing matches); <c>totp
/// remaining</c> reports the seconds left in the current step. Codes are derived from the current UTC
/// time. The secret is supplied encoded (<c>--secret-encoding</c>, default base32). The library
/// factory chain (HMAC → HOTP → TOTP) is constructed directly here — no DI, per the FEATURE-003 plan.
/// </summary>
public static class TotpCommand
{
    // Stateless library factory chain — safe to share across invocations.
    private static readonly ITotpServiceFactory ServiceFactory =
        new TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()));

    /// <summary>Builds the <c>totp</c> command.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command totp = new("totp", "Time-based one-time passwords (TOTP, RFC 6238).");
        totp.Subcommands.Add(CreateGenerate());
        totp.Subcommands.Add(CreateVerify());
        totp.Subcommands.Add(CreateRemaining());
        return totp;
    }

    private static Option<int> PeriodOption() => new("--period", "-p")
    {
        Description = "Time step in seconds. Must be greater than zero (default 30).",
        DefaultValueFactory = _ => 30
    };

    private static int ResolvePeriod(int period)
    {
        if (period <= 0)
            throw new UsageException("--period must be greater than zero.");

        return period;
    }

    private static Command CreateGenerate()
    {
        Option<string> secretOption = OtpOptions.Secret();
        Option<string> secretEncodingOption = OtpOptions.SecretEncoding();
        Option<int> digitsOption = OtpOptions.Digits();
        Option<string> algoOption = OtpOptions.Algorithm();
        Option<int> periodOption = PeriodOption();

        Command command = new("generate", "Generate the TOTP code for the current time step.")
        {
            secretOption,
            secretEncodingOption,
            digitsOption,
            algoOption,
            periodOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                byte[] secret = OtpOptions.DecodeSecret(
                    parseResult.GetValue(secretOption)!, parseResult.GetValue(secretEncodingOption)!);
                int digits = parseResult.GetValue(digitsOption);
                OtpOptions.ValidateDigits(digits);
                OtpHashAlgorithm algorithm = OtpOptions.MapAlgorithm(parseResult.GetValue(algoOption)!);
                int period = ResolvePeriod(parseResult.GetValue(periodOption));

                ITotpService service = ServiceFactory.CreateTotpService(secret, digits, period, algorithm);
                Console.Out.WriteLine(service.Generate());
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
        Option<int> periodOption = PeriodOption();
        Option<string> codeOption = new("--code")
        {
            Description = "The code to verify.",
            Required = true
        };
        Option<int> windowOption = new("--window", "-w")
        {
            Description = "Symmetric drift window: this many steps on each side are checked (default 1).",
            DefaultValueFactory = _ => 1
        };

        Command command = new("verify", "Verify a TOTP code against the current time (a non-match exits 1).")
        {
            secretOption,
            secretEncodingOption,
            digitsOption,
            algoOption,
            periodOption,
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
                int period = ResolvePeriod(parseResult.GetValue(periodOption));
                int window = parseResult.GetValue(windowOption);
                if (window < 0)
                    throw new UsageException("--window must be non-negative.");
                string code = parseResult.GetValue(codeOption)!.Trim();

                ITotpService service = ServiceFactory.CreateTotpService(secret, digits, period, algorithm);
                if (!service.Verify(code, window, out long matchedStep))
                    throw new InvalidCipherTextException("The code did not match any time step in the window.");

                Console.Out.WriteLine(string.Format(
                    CultureInfo.InvariantCulture, "Valid. Matched time step {0}.", matchedStep));
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    private static Command CreateRemaining()
    {
        Option<int> periodOption = PeriodOption();

        Command command = new("remaining", "Report the seconds left in the current TOTP time step.")
        {
            periodOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                int period = ResolvePeriod(parseResult.GetValue(periodOption));

                // GetRemainingSeconds depends only on the period and the current time, not the secret,
                // so a placeholder secret is used purely to construct the service via the library.
                ITotpService service = ServiceFactory.CreateTotpService(new byte[16], periodSeconds: period);
                Console.Out.WriteLine(service.GetRemainingSeconds().ToString(CultureInfo.InvariantCulture));
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }
}
