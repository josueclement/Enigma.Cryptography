using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.Utils;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces RSA key management: generate an RSA key pair at a chosen size, and save / load the public and
/// private keys as PEM (the private key optionally encrypted with a password, AES-256-CBC). Generated and
/// loaded keys are published into the shared <see cref="RsaKeyStore"/> so the RSA operations page can use
/// them. Composes <see cref="IPublicKeyServiceFactory"/> for generation and <see cref="PemUtils"/> for
/// serialization directly (no shared Tools layer — see the FEATURE-002 plan).
/// </summary>
public class KeysPageViewModel : PageViewModelBase
{
    private static readonly FilePickerFileType[] PemFileTypes =
    [
        new FilePickerFileType("PEM key") { Patterns = ["*.pem"] },
        new FilePickerFileType("All files") { Patterns = ["*"] }
    ];

    private readonly IPublicKeyServiceFactory _publicKeyFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly RsaKeyStore _keyStore;
    private readonly DefaultPathsOptions _defaultPaths;

    public KeysPageViewModel(
        IPublicKeyServiceFactory publicKeyFactory,
        IFileDialogService fileDialogService,
        RsaKeyStore keyStore,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _publicKeyFactory = publicKeyFactory;
        _fileDialogService = fileDialogService;
        _keyStore = keyStore;
        _defaultPaths = defaultPaths.Value;

        GenerateCommand = new AsyncRelayCommand(GenerateAsync);
        SavePublicKeyCommand = new AsyncRelayCommand(SavePublicKeyAsync);
        LoadPublicKeyCommand = new AsyncRelayCommand(LoadPublicKeyAsync);
        SavePrivateKeyCommand = new AsyncRelayCommand(SavePrivateKeyAsync);
        LoadPrivateKeyCommand = new AsyncRelayCommand(LoadPrivateKeyAsync);

        _keyStore.Changed += (_, _) => UpdateKeyStatus();
        UpdateKeyStatus();
    }

    public AsyncRelayCommand GenerateCommand { get; }
    public AsyncRelayCommand SavePublicKeyCommand { get; }
    public AsyncRelayCommand LoadPublicKeyCommand { get; }
    public AsyncRelayCommand SavePrivateKeyCommand { get; }
    public AsyncRelayCommand LoadPrivateKeyCommand { get; }

    // --- Generation ---

    // Display order maps directly to the parsed key size below.
    public string[] KeySizeOptions { get; } = ["2048", "3072", "4096"];

    /// <summary>Selected key size; defaults to 2048-bit.</summary>
    public int SelectedKeySizeIndex { get; set => SetProperty(ref field, value); }

    private int KeySizeBits => SelectedKeySizeIndex switch
    {
        1 => 3072,
        2 => 4096,
        _ => 2048
    };

    // --- Private-key serialization options ---

    /// <summary>When true, <see cref="SavePrivateKeyCommand"/> encrypts the PEM with <see cref="SavePassword"/>.</summary>
    public bool EncryptOnSave { get; set => SetProperty(ref field, value); } = true;

    /// <summary>Password used to encrypt the private key on save (when <see cref="EncryptOnSave"/> is set).</summary>
    public string? SavePassword { get; set => SetProperty(ref field, value); }

    /// <summary>Unmasks <see cref="SavePassword"/> in the UI when set.</summary>
    public bool RevealSavePassword { get; set => SetProperty(ref field, value); }

    /// <summary>Password used to decrypt an encrypted private key on load; leave blank for an unencrypted key.</summary>
    public string? LoadPassword { get; set => SetProperty(ref field, value); }

    /// <summary>Unmasks <see cref="LoadPassword"/> in the UI when set.</summary>
    public bool RevealLoadPassword { get; set => SetProperty(ref field, value); }

    // --- Status ---

    public bool HasPublicKey { get; private set => SetProperty(ref field, value); }

    public bool HasPrivateKey { get; private set => SetProperty(ref field, value); }

    public string KeyStatusText { get; private set => SetProperty(ref field, value); } = "";

    private void UpdateKeyStatus()
    {
        HasPublicKey = _keyStore.PublicKey is not null;
        HasPrivateKey = _keyStore.PrivateKey is not null;

        KeyStatusText = (HasPublicKey, HasPrivateKey) switch
        {
            (true, true) => "Public + private keys loaded.",
            (true, false) => "Public key loaded.",
            (false, true) => "Private key loaded.",
            _ => "No keys loaded — generate a pair or load a key."
        };
    }

    // --- Operations ---

    private async Task GenerateAsync()
    {
        var keySize = KeySizeBits;
        await RunBusyAsync(
            "Generating key pair",
            $"Generating a {keySize}-bit RSA key pair...",
            async () =>
            {
                var service = _publicKeyFactory.CreateRsaService();
                var keyPair = await Task.Run(() => service.GenerateKeyPair(keySize));
                _keyStore.SetKeyPair(keyPair);
            },
            $"{keySize}-bit RSA key pair generated.");
    }

    private async Task SavePublicKeyAsync()
    {
        if (_keyStore.PublicKey is not { } publicKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No public key");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Public Key", _defaultPaths.Keys, "public.pem", "pem", true, PemFileTypes);
        if (path is null)
            return;

        await RunBusyAsync(
            "Saving public key",
            "Writing PEM file...",
            () => Task.Run(() =>
            {
                using var fs = File.Create(path);
                PemUtils.SaveKey(publicKey, fs);
            }),
            "Public key saved.");
    }

    private async Task LoadPublicKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load Public Key", false, _defaultPaths.Keys, null, PemFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        await RunBusyAsync(
            "Loading public key",
            "Reading PEM file...",
            async () =>
            {
                var key = await Task.Run(() =>
                {
                    using var fs = File.OpenRead(path);
                    var loaded = PemUtils.LoadKey(fs);
                    if (loaded.IsPrivate)
                        throw new InvalidOperationException("The PEM file contains a private key, not a public key.");
                    return loaded;
                });
                _keyStore.SetPublicKey(key);
            },
            "Public key loaded.");
    }

    private async Task SavePrivateKeyAsync()
    {
        if (_keyStore.PrivateKey is not { } privateKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No private key");
            return;
        }

        var encrypt = EncryptOnSave;
        var password = SavePassword;
        if (encrypt && string.IsNullOrEmpty(password))
        {
            await ShowWarningAsync("Enter a password, or turn off encryption.", "Missing password");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Private Key", _defaultPaths.Keys, "private.pem", "pem", true, PemFileTypes);
        if (path is null)
            return;

        await RunBusyAsync(
            "Saving private key",
            "Writing PEM file...",
            () => Task.Run(() =>
            {
                using var fs = File.Create(path);
                if (encrypt)
                    PemUtils.SavePrivateKey(privateKey, fs, password!);
                else
                    PemUtils.SaveKey(privateKey, fs);
            }),
            encrypt ? "Encrypted private key saved." : "Private key saved (unencrypted).");
    }

    private async Task LoadPrivateKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load Private Key", false, _defaultPaths.Keys, null, PemFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        var password = LoadPassword ?? "";
        await RunBusyAsync(
            "Loading private key",
            "Reading PEM file...",
            async () =>
            {
                var key = await Task.Run(() =>
                {
                    using var fs = File.OpenRead(path);
                    return PemUtils.LoadPrivateKey(fs, password);
                });
                _keyStore.SetPrivateKey(key);
            },
            "Private key loaded.");
    }
}
