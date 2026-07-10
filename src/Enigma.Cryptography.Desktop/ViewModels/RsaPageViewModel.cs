using System;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.PublicKey;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the RSA operations of the library's PublicKey module — PKCS#1 encrypt / decrypt and
/// sign / verify (SHA-1/256/384/512withRSA) — operating on the keys published to the shared
/// <see cref="RsaKeyStore"/> by the Keys page. Small-data only (a single RSA block); the message is read /
/// shown in a selectable encoding (UTF-8 / Hex / Base64) and ciphertext and signatures in Hex or Base64.
/// Operations run inline (a single modular exponentiation); <see cref="IPublicKeyServiceFactory"/> is
/// composed directly (no shared Tools layer — see the FEATURE-002 plan).
/// </summary>
public class RsaPageViewModel : PageViewModelBase
{
    private readonly IPublicKeyServiceFactory _publicKeyFactory;
    private readonly RsaKeyStore _keyStore;

    public RsaPageViewModel(
        IPublicKeyServiceFactory publicKeyFactory,
        RsaKeyStore keyStore,
        IInfoBarService infoBarService,
        IOverlayService overlayService)
        : base(infoBarService, overlayService)
    {
        _publicKeyFactory = publicKeyFactory;
        _keyStore = keyStore;

        EncryptCommand = new RelayCommand(Encrypt);
        DecryptCommand = new RelayCommand(Decrypt);
        SignCommand = new RelayCommand(Sign);
        VerifyCommand = new RelayCommand(Verify);

        _keyStore.Changed += (_, _) => UpdateKeyStatus();
        UpdateKeyStatus();
    }

    public RelayCommand EncryptCommand { get; }
    public RelayCommand DecryptCommand { get; }
    public RelayCommand SignCommand { get; }
    public RelayCommand VerifyCommand { get; }

    // --- Data formats ---

    public string[] MessageEncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>How plaintext / signed-message text is interpreted and displayed. Defaults to UTF-8.</summary>
    public int SelectedMessageEncodingIndex { get; set => SetProperty(ref field, value); }

    public string[] BinaryEncodingOptions { get; } = ["Hex", "Base64"];

    /// <summary>How ciphertext and signatures are shown / read. Defaults to Hex.</summary>
    public int SelectedBinaryEncodingIndex { get; set => SetProperty(ref field, value); }

    // --- Encrypt / decrypt ---

    public string? PlaintextText { get; set => SetProperty(ref field, value); }

    public string? CiphertextText { get; set => SetProperty(ref field, value); }

    // --- Sign / verify ---

    public string[] SignerAlgorithmOptions { get; } =
    [
        SignatureAlgorithms.Sha1WithRsa, SignatureAlgorithms.Sha256WithRsa,
        SignatureAlgorithms.Sha384WithRsa, SignatureAlgorithms.Sha512WithRsa
    ];

    /// <summary>Signature algorithm used by Sign / Verify. Defaults to SHA256withRSA.</summary>
    public int SelectedSignerAlgorithmIndex { get; set => SetProperty(ref field, value); } = 1;

    public string? SignDataText { get; set => SetProperty(ref field, value); }

    public string? SignatureText { get; set => SetProperty(ref field, value); }

    public string? VerifyResultText { get; set => SetProperty(ref field, value); }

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
            (true, false) => "Public key loaded — encrypt / verify available.",
            (false, true) => "Private key loaded — decrypt / sign available.",
            _ => "No keys loaded — generate or load keys on the Keys page."
        };
    }

    // --- Operations ---

    private void Encrypt()
    {
        if (_keyStore.PublicKey is not { } publicKey)
        {
            _ = ShowWarningAsync("Load a public key on the Keys page first.", "No public key");
            return;
        }

        if (string.IsNullOrEmpty(PlaintextText))
        {
            _ = ShowWarningAsync("Enter plaintext to encrypt.", "Nothing to encrypt");
            return;
        }

        try
        {
            var data = InputEncodingHelper.Decode(PlaintextText, MessageFormat);
            var service = _publicKeyFactory.CreateRsaService();
            var cipher = service.Encrypt(data, publicKey);
            CiphertextText = InputEncodingHelper.Encode(cipher, BinaryFormat);
            _ = ShowSuccessAsync("Data encrypted.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void Decrypt()
    {
        if (_keyStore.PrivateKey is not { } privateKey)
        {
            _ = ShowWarningAsync("Load a private key on the Keys page first.", "No private key");
            return;
        }

        if (string.IsNullOrEmpty(CiphertextText))
        {
            _ = ShowWarningAsync("Enter ciphertext to decrypt.", "Nothing to decrypt");
            return;
        }

        try
        {
            var cipher = InputEncodingHelper.Decode(CiphertextText, BinaryFormat);
            var service = _publicKeyFactory.CreateRsaService();
            var data = service.Decrypt(cipher, privateKey);
            PlaintextText = InputEncodingHelper.Encode(data, MessageFormat);
            _ = ShowSuccessAsync("Data decrypted.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void Sign()
    {
        if (_keyStore.PrivateKey is not { } privateKey)
        {
            _ = ShowWarningAsync("Load a private key on the Keys page first.", "No private key");
            return;
        }

        if (string.IsNullOrEmpty(SignDataText))
        {
            _ = ShowWarningAsync("Enter data to sign.", "Nothing to sign");
            return;
        }

        try
        {
            var data = InputEncodingHelper.Decode(SignDataText, MessageFormat);
            var service = _publicKeyFactory.CreateRsaService(SignerAlgorithm);
            var signature = service.Sign(data, privateKey);
            SignatureText = InputEncodingHelper.Encode(signature, BinaryFormat);
            _ = ShowSuccessAsync("Data signed.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void Verify()
    {
        if (_keyStore.PublicKey is not { } publicKey)
        {
            _ = ShowWarningAsync("Load a public key on the Keys page first.", "No public key");
            return;
        }

        if (string.IsNullOrEmpty(SignDataText))
        {
            _ = ShowWarningAsync("Enter the signed data.", "Nothing to verify");
            return;
        }

        if (string.IsNullOrEmpty(SignatureText))
        {
            _ = ShowWarningAsync("Enter the signature to verify.", "No signature");
            return;
        }

        try
        {
            var data = InputEncodingHelper.Decode(SignDataText, MessageFormat);
            var signature = InputEncodingHelper.Decode(SignatureText, BinaryFormat);
            var service = _publicKeyFactory.CreateRsaService(SignerAlgorithm);
            var valid = service.Verify(data, signature, publicKey);

            if (valid)
            {
                VerifyResultText = "Valid — the signature matches the data.";
                _ = ShowSuccessAsync(VerifyResultText, "Signature verified");
            }
            else
            {
                VerifyResultText = "Invalid — the signature does not match the data.";
                _ = ShowWarningAsync(VerifyResultText, "Signature rejected");
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // --- Helpers ---

    private TextEncodingFormat MessageFormat => InputEncodingHelper.FromIndex(SelectedMessageEncodingIndex);

    private TextEncodingFormat BinaryFormat =>
        SelectedBinaryEncodingIndex == 1 ? TextEncodingFormat.Base64 : TextEncodingFormat.Hex;

    private string SignerAlgorithm => SelectedSignerAlgorithmIndex switch
    {
        0 => SignatureAlgorithms.Sha1WithRsa,
        2 => SignatureAlgorithms.Sha384WithRsa,
        3 => SignatureAlgorithms.Sha512WithRsa,
        _ => SignatureAlgorithms.Sha256WithRsa
    };
}
