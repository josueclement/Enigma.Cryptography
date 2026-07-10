using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.Utils;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's post-quantum module on a single page with two independent sections:
/// <b>ML-DSA</b> (module-lattice digital signatures — keygen / sign / verify at security levels 44 / 65 / 87,
/// with an optional deterministic-signing toggle) and <b>ML-KEM</b> (module-lattice key encapsulation —
/// keygen / encapsulate / decapsulate at levels 512 / 768 / 1024). Each family holds its own key pair
/// in-memory (no cross-page sharing is needed, unlike RSA), and can save / load public and private keys as
/// PEM (private keys optionally password-encrypted, AES-256-CBC). Composes <see cref="IMLDsaServiceFactory"/>
/// / <see cref="IMLKemServiceFactory"/> for the crypto and <see cref="PemUtils"/> for serialization directly
/// (no shared Tools layer — see the FEATURE-002 plan).
/// </summary>
public class PqcPageViewModel : PageViewModelBase
{
    private static readonly FilePickerFileType[] PemFileTypes =
    [
        new FilePickerFileType("PEM key") { Patterns = ["*.pem"] },
        new FilePickerFileType("All files") { Patterns = ["*"] }
    ];

    private readonly IMLDsaServiceFactory _dsaFactory;
    private readonly IMLKemServiceFactory _kemFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // In-memory key material for each family; both operations and persistence live on this one page.
    private AsymmetricKeyParameter? _dsaPublicKey;
    private AsymmetricKeyParameter? _dsaPrivateKey;
    private AsymmetricKeyParameter? _kemPublicKey;
    private AsymmetricKeyParameter? _kemPrivateKey;

    public PqcPageViewModel(
        IMLDsaServiceFactory dsaFactory,
        IMLKemServiceFactory kemFactory,
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _dsaFactory = dsaFactory;
        _kemFactory = kemFactory;
        _fileDialogService = fileDialogService;
        _defaultPaths = defaultPaths.Value;

        GenerateDsaKeyPairCommand = new AsyncRelayCommand(GenerateDsaKeyPairAsync);
        SaveDsaPublicKeyCommand = new AsyncRelayCommand(SaveDsaPublicKeyAsync);
        LoadDsaPublicKeyCommand = new AsyncRelayCommand(LoadDsaPublicKeyAsync);
        SaveDsaPrivateKeyCommand = new AsyncRelayCommand(SaveDsaPrivateKeyAsync);
        LoadDsaPrivateKeyCommand = new AsyncRelayCommand(LoadDsaPrivateKeyAsync);
        SignCommand = new RelayCommand(Sign);
        VerifyCommand = new RelayCommand(Verify);

        GenerateKemKeyPairCommand = new AsyncRelayCommand(GenerateKemKeyPairAsync);
        SaveKemPublicKeyCommand = new AsyncRelayCommand(SaveKemPublicKeyAsync);
        LoadKemPublicKeyCommand = new AsyncRelayCommand(LoadKemPublicKeyAsync);
        SaveKemPrivateKeyCommand = new AsyncRelayCommand(SaveKemPrivateKeyAsync);
        LoadKemPrivateKeyCommand = new AsyncRelayCommand(LoadKemPrivateKeyAsync);
        EncapsulateCommand = new RelayCommand(Encapsulate);
        DecapsulateCommand = new RelayCommand(Decapsulate);

        UpdateDsaKeyStatus();
        UpdateKemKeyStatus();
    }

    // --- Shared data formats ---

    public string[] MessageEncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>How the signed-message text is interpreted / displayed (ML-DSA). Defaults to UTF-8.</summary>
    public int SelectedMessageEncodingIndex { get; set => SetProperty(ref field, value); }

    public string[] BinaryEncodingOptions { get; } = ["Hex", "Base64"];

    /// <summary>How signatures, encapsulations and shared secrets are shown / read. Defaults to Hex.</summary>
    public int SelectedBinaryEncodingIndex { get; set => SetProperty(ref field, value); }

    private TextEncodingFormat MessageFormat => InputEncodingHelper.FromIndex(SelectedMessageEncodingIndex);

    private TextEncodingFormat BinaryFormat =>
        SelectedBinaryEncodingIndex == 1 ? TextEncodingFormat.Base64 : TextEncodingFormat.Hex;

    // =====================================================================================
    // ML-DSA — signatures
    // =====================================================================================

    public AsyncRelayCommand GenerateDsaKeyPairCommand { get; }
    public AsyncRelayCommand SaveDsaPublicKeyCommand { get; }
    public AsyncRelayCommand LoadDsaPublicKeyCommand { get; }
    public AsyncRelayCommand SaveDsaPrivateKeyCommand { get; }
    public AsyncRelayCommand LoadDsaPrivateKeyCommand { get; }
    public RelayCommand SignCommand { get; }
    public RelayCommand VerifyCommand { get; }

    public string[] DsaLevelOptions { get; } = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    /// <summary>Selected ML-DSA security level; defaults to ML-DSA-65 (NIST level 3).</summary>
    public int SelectedDsaLevelIndex { get; set => SetProperty(ref field, value); } = 1;

    /// <summary>When set, signing is deterministic (no per-signature randomness).</summary>
    public bool DsaDeterministic { get; set => SetProperty(ref field, value); }

    /// <summary>When true, <see cref="SaveDsaPrivateKeyCommand"/> encrypts the PEM with <see cref="DsaSavePassword"/>.</summary>
    public bool DsaEncryptOnSave { get; set => SetProperty(ref field, value); } = true;

    public string? DsaSavePassword { get; set => SetProperty(ref field, value); }

    public bool RevealDsaSavePassword { get; set => SetProperty(ref field, value); }

    /// <summary>Password used to decrypt an encrypted private key on load; leave blank for an unencrypted key.</summary>
    public string? DsaLoadPassword { get; set => SetProperty(ref field, value); }

    public bool RevealDsaLoadPassword { get; set => SetProperty(ref field, value); }

    public string? DsaSignDataText { get; set => SetProperty(ref field, value); }

    public string? DsaSignatureText { get; set => SetProperty(ref field, value); }

    public string? DsaVerifyResultText { get; set => SetProperty(ref field, value); }

    public bool HasDsaPublicKey { get; private set => SetProperty(ref field, value); }

    public bool HasDsaPrivateKey { get; private set => SetProperty(ref field, value); }

    public string DsaKeyStatusText { get; private set => SetProperty(ref field, value); } = "";

    private IMLDsaService CreateDsaService() => SelectedDsaLevelIndex switch
    {
        0 => _dsaFactory.CreateDsa44Service(DsaDeterministic),
        2 => _dsaFactory.CreateDsa87Service(DsaDeterministic),
        _ => _dsaFactory.CreateDsa65Service(DsaDeterministic)
    };

    private string DsaLevelLabel => DsaLevelOptions[Math.Clamp(SelectedDsaLevelIndex, 0, DsaLevelOptions.Length - 1)];

    private void UpdateDsaKeyStatus()
    {
        HasDsaPublicKey = _dsaPublicKey is not null;
        HasDsaPrivateKey = _dsaPrivateKey is not null;

        DsaKeyStatusText = (HasDsaPublicKey, HasDsaPrivateKey) switch
        {
            (true, true) => "Public + private keys loaded.",
            (true, false) => "Public key loaded — verify available.",
            (false, true) => "Private key loaded — sign available.",
            _ => "No keys loaded — generate a pair or load a key."
        };
    }

    private async Task GenerateDsaKeyPairAsync()
    {
        var label = DsaLevelLabel;
        await RunBusyAsync(
            "Generating key pair",
            $"Generating a {label} key pair...",
            async () =>
            {
                var service = CreateDsaService();
                var keyPair = await Task.Run(service.GenerateKeyPair);
                _dsaPublicKey = keyPair.Public;
                _dsaPrivateKey = keyPair.Private;
                UpdateDsaKeyStatus();
            },
            $"{label} key pair generated.");
    }

    private async Task SaveDsaPublicKeyAsync()
    {
        if (_dsaPublicKey is not { } publicKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No public key");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save ML-DSA Public Key", _defaultPaths.Keys, "mldsa-public.pem", "pem", true, PemFileTypes);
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

    private async Task LoadDsaPublicKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load ML-DSA Public Key", false, _defaultPaths.Keys, null, PemFileTypes);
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
                _dsaPublicKey = key;
                UpdateDsaKeyStatus();
            },
            "Public key loaded.");
    }

    private async Task SaveDsaPrivateKeyAsync()
    {
        if (_dsaPrivateKey is not { } privateKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No private key");
            return;
        }

        var encrypt = DsaEncryptOnSave;
        var password = DsaSavePassword;
        if (encrypt && string.IsNullOrEmpty(password))
        {
            await ShowWarningAsync("Enter a password, or turn off encryption.", "Missing password");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save ML-DSA Private Key", _defaultPaths.Keys, "mldsa-private.pem", "pem", true, PemFileTypes);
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

    private async Task LoadDsaPrivateKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load ML-DSA Private Key", false, _defaultPaths.Keys, null, PemFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        var password = DsaLoadPassword ?? "";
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
                _dsaPrivateKey = key;
                UpdateDsaKeyStatus();
            },
            "Private key loaded.");
    }

    private void Sign()
    {
        if (_dsaPrivateKey is not { } privateKey)
        {
            _ = ShowWarningAsync("Generate or load a private key first.", "No private key");
            return;
        }

        if (string.IsNullOrEmpty(DsaSignDataText))
        {
            _ = ShowWarningAsync("Enter data to sign.", "Nothing to sign");
            return;
        }

        try
        {
            var data = InputEncodingHelper.Decode(DsaSignDataText, MessageFormat);
            var signature = CreateDsaService().Sign(data, privateKey);
            DsaSignatureText = InputEncodingHelper.Encode(signature, BinaryFormat);
            _ = ShowSuccessAsync("Data signed.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void Verify()
    {
        if (_dsaPublicKey is not { } publicKey)
        {
            _ = ShowWarningAsync("Generate or load a public key first.", "No public key");
            return;
        }

        if (string.IsNullOrEmpty(DsaSignDataText))
        {
            _ = ShowWarningAsync("Enter the signed data.", "Nothing to verify");
            return;
        }

        if (string.IsNullOrEmpty(DsaSignatureText))
        {
            _ = ShowWarningAsync("Enter the signature to verify.", "No signature");
            return;
        }

        try
        {
            var data = InputEncodingHelper.Decode(DsaSignDataText, MessageFormat);
            var signature = InputEncodingHelper.Decode(DsaSignatureText, BinaryFormat);
            var valid = CreateDsaService().Verify(data, signature, publicKey);

            if (valid)
            {
                DsaVerifyResultText = "Valid — the signature matches the data.";
                _ = ShowSuccessAsync(DsaVerifyResultText, "Signature verified");
            }
            else
            {
                DsaVerifyResultText = "Invalid — the signature does not match the data.";
                _ = ShowWarningAsync(DsaVerifyResultText, "Signature rejected");
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // =====================================================================================
    // ML-KEM — key encapsulation
    // =====================================================================================

    public AsyncRelayCommand GenerateKemKeyPairCommand { get; }
    public AsyncRelayCommand SaveKemPublicKeyCommand { get; }
    public AsyncRelayCommand LoadKemPublicKeyCommand { get; }
    public AsyncRelayCommand SaveKemPrivateKeyCommand { get; }
    public AsyncRelayCommand LoadKemPrivateKeyCommand { get; }
    public RelayCommand EncapsulateCommand { get; }
    public RelayCommand DecapsulateCommand { get; }

    public string[] KemLevelOptions { get; } = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    /// <summary>Selected ML-KEM security level; defaults to ML-KEM-768 (NIST level 3).</summary>
    public int SelectedKemLevelIndex { get; set => SetProperty(ref field, value); } = 1;

    /// <summary>When true, <see cref="SaveKemPrivateKeyCommand"/> encrypts the PEM with <see cref="KemSavePassword"/>.</summary>
    public bool KemEncryptOnSave { get; set => SetProperty(ref field, value); } = true;

    public string? KemSavePassword { get; set => SetProperty(ref field, value); }

    public bool RevealKemSavePassword { get; set => SetProperty(ref field, value); }

    /// <summary>Password used to decrypt an encrypted private key on load; leave blank for an unencrypted key.</summary>
    public string? KemLoadPassword { get; set => SetProperty(ref field, value); }

    public bool RevealKemLoadPassword { get; set => SetProperty(ref field, value); }

    public string? KemEncapsulationText { get; set => SetProperty(ref field, value); }

    public string? KemSecretText { get; set => SetProperty(ref field, value); }

    public bool HasKemPublicKey { get; private set => SetProperty(ref field, value); }

    public bool HasKemPrivateKey { get; private set => SetProperty(ref field, value); }

    public string KemKeyStatusText { get; private set => SetProperty(ref field, value); } = "";

    private IMLKemService CreateKemService() => SelectedKemLevelIndex switch
    {
        0 => _kemFactory.CreateKem512Service(),
        2 => _kemFactory.CreateKem1024Service(),
        _ => _kemFactory.CreateKem768Service()
    };

    private string KemLevelLabel => KemLevelOptions[Math.Clamp(SelectedKemLevelIndex, 0, KemLevelOptions.Length - 1)];

    private void UpdateKemKeyStatus()
    {
        HasKemPublicKey = _kemPublicKey is not null;
        HasKemPrivateKey = _kemPrivateKey is not null;

        KemKeyStatusText = (HasKemPublicKey, HasKemPrivateKey) switch
        {
            (true, true) => "Public + private keys loaded.",
            (true, false) => "Public key loaded — encapsulate available.",
            (false, true) => "Private key loaded — decapsulate available.",
            _ => "No keys loaded — generate a pair or load a key."
        };
    }

    private async Task GenerateKemKeyPairAsync()
    {
        var label = KemLevelLabel;
        await RunBusyAsync(
            "Generating key pair",
            $"Generating a {label} key pair...",
            async () =>
            {
                var service = CreateKemService();
                var keyPair = await Task.Run(service.GenerateKeyPair);
                _kemPublicKey = keyPair.Public;
                _kemPrivateKey = keyPair.Private;
                UpdateKemKeyStatus();
            },
            $"{label} key pair generated.");
    }

    private async Task SaveKemPublicKeyAsync()
    {
        if (_kemPublicKey is not { } publicKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No public key");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save ML-KEM Public Key", _defaultPaths.Keys, "mlkem-public.pem", "pem", true, PemFileTypes);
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

    private async Task LoadKemPublicKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load ML-KEM Public Key", false, _defaultPaths.Keys, null, PemFileTypes);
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
                _kemPublicKey = key;
                UpdateKemKeyStatus();
            },
            "Public key loaded.");
    }

    private async Task SaveKemPrivateKeyAsync()
    {
        if (_kemPrivateKey is not { } privateKey)
        {
            await ShowWarningAsync("Generate or load a key pair first.", "No private key");
            return;
        }

        var encrypt = KemEncryptOnSave;
        var password = KemSavePassword;
        if (encrypt && string.IsNullOrEmpty(password))
        {
            await ShowWarningAsync("Enter a password, or turn off encryption.", "Missing password");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save ML-KEM Private Key", _defaultPaths.Keys, "mlkem-private.pem", "pem", true, PemFileTypes);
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

    private async Task LoadKemPrivateKeyAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load ML-KEM Private Key", false, _defaultPaths.Keys, null, PemFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        var password = KemLoadPassword ?? "";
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
                _kemPrivateKey = key;
                UpdateKemKeyStatus();
            },
            "Private key loaded.");
    }

    private void Encapsulate()
    {
        if (_kemPublicKey is not { } publicKey)
        {
            _ = ShowWarningAsync("Generate or load a public key first.", "No public key");
            return;
        }

        try
        {
            var (encapsulation, secret) = CreateKemService().Encapsulate(publicKey);
            KemEncapsulationText = InputEncodingHelper.Encode(encapsulation, BinaryFormat);
            KemSecretText = InputEncodingHelper.Encode(secret, BinaryFormat);
            _ = ShowSuccessAsync("Shared secret encapsulated.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void Decapsulate()
    {
        if (_kemPrivateKey is not { } privateKey)
        {
            _ = ShowWarningAsync("Generate or load a private key first.", "No private key");
            return;
        }

        if (string.IsNullOrEmpty(KemEncapsulationText))
        {
            _ = ShowWarningAsync("Enter the encapsulation to decapsulate.", "Nothing to decapsulate");
            return;
        }

        try
        {
            var encapsulation = InputEncodingHelper.Decode(KemEncapsulationText, BinaryFormat);
            var secret = CreateKemService().Decapsulate(encapsulation, privateKey);
            KemSecretText = InputEncodingHelper.Encode(secret, BinaryFormat);
            _ = ShowSuccessAsync("Shared secret recovered.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }
}
