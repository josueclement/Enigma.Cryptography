using System;
using System.Text;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.KDF;
using Enigma.Cryptography.Utils;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's KDF module: PBKDF2 and Argon2 password-based key derivation. The function is
/// chosen with a selector that shows the matching parameter group (iterations for PBKDF2; iterations,
/// parallelism, memory, variant and version for Argon2). The password is entered masked; the salt is
/// entered in a selectable encoding (UTF-8 / Hex / Base64) and can be filled from the secure random
/// generator. The derived key is shown as Hex or Base64. Derivation is CPU-bound (memory-hard for
/// Argon2), so it runs on a background thread behind the shared indeterminate overlay (see
/// <see cref="PageViewModelBase.RunBusyAsync"/>).
/// </summary>
public class KdfPageViewModel : PageViewModelBase
{
    private readonly IPbkdf2ServiceFactory _pbkdf2Factory;
    private readonly IArgon2ServiceFactory _argon2Factory;

    // Parsed salt, populated by ValidateInputs so the command does not re-parse.
    private byte[] _salt = [];

    public KdfPageViewModel(
        IPbkdf2ServiceFactory pbkdf2Factory,
        IArgon2ServiceFactory argon2Factory,
        IInfoBarService infoBarService,
        IOverlayService overlayService)
        : base(infoBarService, overlayService)
    {
        _pbkdf2Factory = pbkdf2Factory;
        _argon2Factory = argon2Factory;

        DeriveCommand = new AsyncRelayCommand(DeriveAsync);
        GenerateSaltCommand = new RelayCommand(GenerateSalt);
    }

    public AsyncRelayCommand DeriveCommand { get; }
    public RelayCommand GenerateSaltCommand { get; }

    // --- Function selector ---

    public string[] FunctionOptions { get; } = ["PBKDF2", "Argon2"];

    public int SelectedFunctionIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowPbkdf2));
                OnPropertyChanged(nameof(ShowArgon2));
            }
        }
    }

    public bool ShowPbkdf2 => SelectedFunctionIndex == 0;
    public bool ShowArgon2 => SelectedFunctionIndex == 1;

    // --- Common parameters ---

    /// <summary>Desired derived-key length in bytes. Defaults to 32 (256-bit key).</summary>
    public int KeySizeBytes { get; set => SetProperty(ref field, value); } = 32;

    public string? Password
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                PasswordHasError = false;
        }
    }

    public bool PasswordHasError { get; set => SetProperty(ref field, value); }

    /// <summary>When true the password characters are shown instead of masked.</summary>
    public bool RevealPassword { get; set => SetProperty(ref field, value); }

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read / write the salt text. Defaults to Hex.</summary>
    public int SelectedSaltEncodingIndex { get; set => SetProperty(ref field, value); } = 1;

    public string? SaltText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                SaltHasError = false;
        }
    }

    public bool SaltHasError { get; set => SetProperty(ref field, value); }

    /// <summary>Number of random bytes produced by <see cref="GenerateSaltCommand"/>. Defaults to 16.</summary>
    public int SaltSizeBytes { get; set => SetProperty(ref field, value); } = 16;

    /// <summary>Encoding used to present the derived key; Hex or Base64 only. Defaults to Hex.</summary>
    public string[] OutputEncodingOptions { get; } = ["Hex", "Base64"];

    public int SelectedOutputEncodingIndex { get; set => SetProperty(ref field, value); }

    public string? OutputText { get; set => SetProperty(ref field, value); }

    // --- PBKDF2 parameters ---

    /// <summary>PBKDF2 iteration count. Defaults to 600,000 (OWASP 2023 recommendation).</summary>
    public int Pbkdf2Iterations { get; set => SetProperty(ref field, value); } = 600_000;

    // --- Argon2 parameters ---

    /// <summary>Argon2 iteration count (time cost). Defaults to 10.</summary>
    public int Argon2Iterations { get; set => SetProperty(ref field, value); } = 10;

    /// <summary>Argon2 degree of parallelism. Defaults to 4.</summary>
    public int Argon2Parallelism { get; set => SetProperty(ref field, value); } = 4;

    /// <summary>Argon2 memory cost expressed as a power of two (16 → 64 MiB). Defaults to 16.</summary>
    public int Argon2MemoryPowOfTwo { get; set => SetProperty(ref field, value); } = 16;

    // Index maps directly to the BouncyCastle variant constant (Argon2d=0, Argon2i=1, Argon2id=2).
    public string[] Argon2VariantOptions { get; } = ["Argon2d", "Argon2i", "Argon2id"];

    public int SelectedArgon2VariantIndex { get; set => SetProperty(ref field, value); } = 2;

    public string[] Argon2VersionOptions { get; } = ["1.0 (0x10)", "1.3 (0x13)"];

    public int SelectedArgon2VersionIndex { get; set => SetProperty(ref field, value); } = 1;

    private void GenerateSalt()
    {
        if (SaltSizeBytes <= 0)
        {
            SaltHasError = true;
            _ = ShowWarningAsync("Salt size must be greater than zero.", "Invalid salt size");
            return;
        }

        var format = InputEncodingHelper.FromIndex(SelectedSaltEncodingIndex);
        var salt = RandomUtils.GenerateRandomBytes(SaltSizeBytes);
        SaltText = InputEncodingHelper.Encode(salt, format);
    }

    private bool ValidateInputs()
    {
        PasswordHasError = string.IsNullOrEmpty(Password);

        var saltFormat = InputEncodingHelper.FromIndex(SelectedSaltEncodingIndex);
        SaltHasError = !TryDecode(SaltText, saltFormat, out _salt);

        return !(PasswordHasError || SaltHasError);
    }

    private async Task DeriveAsync()
    {
        if (IsBusy) return;
        if (!ValidateInputs())
        {
            await ShowWarningAsync("Please correct the highlighted fields.", "Invalid input");
            return;
        }

        var outputFormat = SelectedOutputEncodingIndex == 0 ? TextEncodingFormat.Hex : TextEncodingFormat.Base64;
        var password = Password!;

        if (ShowPbkdf2)
        {
            await RunBusyAsync(
                "Deriving key",
                "Running PBKDF2...",
                async () =>
                {
                    var service = _pbkdf2Factory.CreatePbkdf2Service();
                    var derived = await Task.Run(
                        () => service.GenerateKey(KeySizeBytes, password, _salt, Pbkdf2Iterations));
                    OutputText = InputEncodingHelper.Encode(derived, outputFormat);
                },
                "Key derived.");
        }
        else
        {
            var variant = (Argon2Variant)SelectedArgon2VariantIndex; // index == Argon2Variant enum value
            var version = SelectedArgon2VersionIndex == 0 ? Argon2Version.Version10 : Argon2Version.Version13;

            await RunBusyAsync(
                "Deriving key",
                "Running Argon2...",
                async () =>
                {
                    var passwordBytes = Encoding.UTF8.GetBytes(password);
                    try
                    {
                        var service = _argon2Factory.CreateArgon2Service();
                        var derived = await Task.Run(
                            () => service.GenerateKey(
                                KeySizeBytes,
                                passwordBytes,
                                _salt,
                                Argon2Iterations,
                                Argon2Parallelism,
                                Argon2MemoryPowOfTwo,
                                variant,
                                version));
                        OutputText = InputEncodingHelper.Encode(derived, outputFormat);
                    }
                    finally
                    {
                        Array.Clear(passwordBytes, 0, passwordBytes.Length);
                    }
                },
                "Key derived.");
        }
    }

    private static bool TryDecode(string? text, TextEncodingFormat format, out byte[] bytes)
    {
        try
        {
            bytes = InputEncodingHelper.Decode(text, format);
            return true;
        }
        catch
        {
            bytes = [];
            return false;
        }
    }
}
