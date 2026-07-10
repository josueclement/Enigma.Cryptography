using System;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Otp;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's OTP module: HOTP (RFC 4226, counter-based) and TOTP (RFC 6238, time-based)
/// code generation and verification, plus <c>otpauth://totp/</c> provisioning-URI build and parse. A mode
/// selector shows the matching parameter group (counter for HOTP; period and remaining-seconds for TOTP).
/// The shared secret is entered in a selectable encoding — Base32 (the authenticator-app convention and the
/// default), Hex, Base64 or UTF-8 — and can be filled from the secure random generator. All operations are a
/// single HMAC and run inline (no overlay); the factories are composed directly
/// (<see cref="IHotpServiceFactory"/> ← HMAC, <see cref="ITotpServiceFactory"/> ← HOTP) and
/// <see cref="OtpProvisioning"/> is used statically.
/// </summary>
public class OtpPageViewModel : PageViewModelBase
{
    private readonly IHotpServiceFactory _hotpFactory;
    private readonly ITotpServiceFactory _totpFactory;
    private readonly Base32Service _base32 = new();

    public OtpPageViewModel(
        IHotpServiceFactory hotpFactory,
        ITotpServiceFactory totpFactory,
        IInfoBarService infoBarService,
        IOverlayService overlayService)
        : base(infoBarService, overlayService)
    {
        _hotpFactory = hotpFactory;
        _totpFactory = totpFactory;

        GenerateSecretCommand = new RelayCommand(GenerateSecret);
        GenerateCodeCommand = new RelayCommand(GenerateCode);
        VerifyCodeCommand = new RelayCommand(VerifyCode);
        BuildUriCommand = new RelayCommand(BuildUri);
        ParseUriCommand = new RelayCommand(ParseUri);
    }

    public RelayCommand GenerateSecretCommand { get; }
    public RelayCommand GenerateCodeCommand { get; }
    public RelayCommand VerifyCodeCommand { get; }
    public RelayCommand BuildUriCommand { get; }
    public RelayCommand ParseUriCommand { get; }

    // --- Mode selector ---

    public string[] ModeOptions { get; } = ["TOTP (time-based)", "HOTP (counter-based)"];

    public int SelectedModeIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowTotp));
                OnPropertyChanged(nameof(ShowHotp));
            }
        }
    }

    public bool ShowTotp => SelectedModeIndex == 0;
    public bool ShowHotp => SelectedModeIndex == 1;

    // --- Shared secret ---

    /// <summary>Encoding of the secret text; Base32 (default) is the authenticator-app convention.</summary>
    public string[] SecretEncodingOptions { get; } = ["Base32", "Hex", "Base64", "UTF-8"];

    public int SelectedSecretEncodingIndex { get; set => SetProperty(ref field, value); }

    public string? SecretText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                SecretHasError = false;
        }
    }

    public bool SecretHasError { get; set => SetProperty(ref field, value); }

    /// <summary>Number of random bytes produced by <see cref="GenerateSecretCommand"/>. Must be at least 16. Defaults to 20 (160-bit).</summary>
    public int SecretSizeBytes { get; set => SetProperty(ref field, value); } = 20;

    // --- Parameters ---

    /// <summary>Number of digits in generated codes. Must be between 4 and 9. Defaults to 6.</summary>
    public int Digits { get; set => SetProperty(ref field, value); } = 6;

    public string[] AlgorithmOptions { get; } = ["SHA-1", "SHA-256", "SHA-512"];

    public int SelectedAlgorithmIndex { get; set => SetProperty(ref field, value); }

    /// <summary>HOTP counter (moving factor). Defaults to 0.</summary>
    public int CounterValue { get; set => SetProperty(ref field, value); }

    /// <summary>TOTP time step in seconds. Must be greater than zero. Defaults to 30.</summary>
    public int PeriodSeconds { get; set => SetProperty(ref field, value); } = 30;

    /// <summary>
    /// Verification look-ahead / drift window. For HOTP, counters <c>counter</c>..<c>counter+window</c> are
    /// checked (typically 0). For TOTP, the window is symmetric — this many steps on each side (typically 1).
    /// Defaults to 1.
    /// </summary>
    public int VerificationWindow { get; set => SetProperty(ref field, value); } = 1;

    // --- Generate ---

    public string? GeneratedCode { get; set => SetProperty(ref field, value); }

    /// <summary>Seconds remaining in the current TOTP step; set on each TOTP generate.</summary>
    public string? RemainingSecondsText { get; set => SetProperty(ref field, value); }

    // --- Verify ---

    public string? VerifyCodeInput
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                VerifyResultText = null;
        }
    }

    public string? VerifyResultText { get; set => SetProperty(ref field, value); }

    // --- Provisioning (otpauth URI) ---

    public string? Issuer { get; set => SetProperty(ref field, value); }

    public string? AccountName { get; set => SetProperty(ref field, value); }

    /// <summary>Holds the built provisioning URI and is also the input parsed by <see cref="ParseUriCommand"/>.</summary>
    public string? OtpUri { get; set => SetProperty(ref field, value); }

    // --- Operations ---

    private void GenerateSecret()
    {
        if (SecretSizeBytes < 16)
        {
            SecretHasError = true;
            _ = ShowWarningAsync("Secret size must be at least 16 bytes.", "Invalid size");
            return;
        }

        var secret = OtpProvisioning.GenerateSecret(SecretSizeBytes);
        SecretText = EncodeSecret(secret);
    }

    private void GenerateCode()
    {
        if (!TryDecodeSecret(out var secret))
        {
            SecretHasError = true;
            _ = ShowWarningAsync("Enter a valid secret, or generate one.", "Invalid secret");
            return;
        }

        if (!ValidateDigits())
            return;

        try
        {
            if (ShowHotp)
            {
                var service = _hotpFactory.CreateHotpService(secret, Digits, Algorithm);
                GeneratedCode = service.Generate(CounterValue);
                RemainingSecondsText = null;
            }
            else
            {
                if (!ValidatePeriod())
                    return;

                var service = _totpFactory.CreateTotpService(secret, Digits, PeriodSeconds, Algorithm);
                GeneratedCode = service.Generate();
                RemainingSecondsText = $"{service.GetRemainingSeconds()} s remaining in current step";
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void VerifyCode()
    {
        if (string.IsNullOrWhiteSpace(VerifyCodeInput))
        {
            _ = ShowWarningAsync("Enter a code to verify.", "Nothing to verify");
            return;
        }

        if (!TryDecodeSecret(out var secret))
        {
            SecretHasError = true;
            _ = ShowWarningAsync("Enter a valid secret, or generate one.", "Invalid secret");
            return;
        }

        if (!ValidateDigits())
            return;

        if (VerificationWindow < 0)
        {
            _ = ShowWarningAsync("The window must be non-negative.", "Invalid window");
            return;
        }

        var code = VerifyCodeInput!.Trim();

        try
        {
            bool valid;
            long matched;
            string factorLabel;

            if (ShowHotp)
            {
                var service = _hotpFactory.CreateHotpService(secret, Digits, Algorithm);
                valid = service.Verify(code, CounterValue, VerificationWindow, out matched);
                factorLabel = "counter";
            }
            else
            {
                if (!ValidatePeriod())
                    return;

                var service = _totpFactory.CreateTotpService(secret, Digits, PeriodSeconds, Algorithm);
                valid = service.Verify(code, VerificationWindow, out matched);
                factorLabel = "time step";
            }

            if (valid)
            {
                VerifyResultText = $"Valid — matched {factorLabel} {matched}.";
                _ = ShowSuccessAsync(VerifyResultText, "Code verified");
            }
            else
            {
                VerifyResultText = "Invalid — the code did not match any value in the window.";
                _ = ShowWarningAsync(VerifyResultText, "Code rejected");
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void BuildUri()
    {
        if (!TryDecodeSecret(out var secret))
        {
            SecretHasError = true;
            _ = ShowWarningAsync("Enter a valid secret, or generate one.", "Invalid secret");
            return;
        }

        if (string.IsNullOrWhiteSpace(AccountName))
        {
            _ = ShowWarningAsync("Account name is required to build a provisioning URI.", "Missing account");
            return;
        }

        if (!ValidateDigits() || !ValidatePeriod())
            return;

        try
        {
            OtpUri = OtpProvisioning.BuildUri(Issuer ?? string.Empty, AccountName!, secret, Digits, PeriodSeconds, Algorithm);
            _ = ShowSuccessAsync("Provisioning URI built.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void ParseUri()
    {
        if (string.IsNullOrWhiteSpace(OtpUri))
        {
            _ = ShowWarningAsync("Enter an otpauth:// URI to parse.", "Nothing to parse");
            return;
        }

        try
        {
            var parameters = OtpProvisioning.ParseUri(OtpUri!.Trim());

            // Provisioning URIs are TOTP-only; reflect the parsed values in TOTP mode.
            SelectedModeIndex = 0;
            Issuer = parameters.Issuer;
            AccountName = parameters.AccountName;
            Digits = parameters.Digits;
            PeriodSeconds = parameters.PeriodSeconds;
            SelectedAlgorithmIndex = AlgorithmToIndex(parameters.Algorithm);
            SecretText = EncodeSecret(parameters.Secret);
            _ = ShowSuccessAsync("Provisioning URI parsed.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // --- Helpers ---

    private OtpHashAlgorithm Algorithm => SelectedAlgorithmIndex switch
    {
        1 => OtpHashAlgorithm.Sha256,
        2 => OtpHashAlgorithm.Sha512,
        _ => OtpHashAlgorithm.Sha1
    };

    private static int AlgorithmToIndex(OtpHashAlgorithm algorithm) => algorithm switch
    {
        OtpHashAlgorithm.Sha256 => 1,
        OtpHashAlgorithm.Sha512 => 2,
        _ => 0
    };

    private bool ValidateDigits()
    {
        if (Digits is >= 4 and <= 9)
            return true;

        _ = ShowWarningAsync("Digits must be between 4 and 9.", "Invalid digits");
        return false;
    }

    private bool ValidatePeriod()
    {
        if (PeriodSeconds > 0)
            return true;

        _ = ShowWarningAsync("The period must be greater than zero.", "Invalid period");
        return false;
    }

    private string EncodeSecret(byte[] data) => SelectedSecretEncodingIndex switch
    {
        0 => _base32.Encode(data),
        1 => InputEncodingHelper.Encode(data, TextEncodingFormat.Hex),
        2 => InputEncodingHelper.Encode(data, TextEncodingFormat.Base64),
        _ => InputEncodingHelper.Encode(data, TextEncodingFormat.Utf8)
    };

    private bool TryDecodeSecret(out byte[] secret)
    {
        try
        {
            secret = SelectedSecretEncodingIndex switch
            {
                0 => _base32.Decode(SecretText ?? ""),
                1 => InputEncodingHelper.Decode(SecretText, TextEncodingFormat.Hex),
                2 => InputEncodingHelper.Decode(SecretText, TextEncodingFormat.Base64),
                _ => InputEncodingHelper.Decode(SecretText, TextEncodingFormat.Utf8)
            };
            return secret.Length > 0;
        }
        catch
        {
            secret = [];
            return false;
        }
    }
}
