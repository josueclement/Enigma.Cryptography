using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.Utils;
using Enigma.Cryptography.X509;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's X.509 module on a single page as a small end-to-end PKI workflow:
/// generate a self-signed certificate (which doubles as a CA), create and verify a PKCS#10 CSR,
/// issue an end-entity certificate from that CSR, and validate the issued certificate's chain against
/// the CA. The primary certificate can be inspected (<see cref="CertificateInfo"/>) and round-tripped as
/// PEM / DER or a password-protected PKCS#12 (PFX). All key material and certificates are held in-memory on
/// this page (no cross-page sharing). Composes <see cref="IX509CertificateServiceFactory"/> for the X.509
/// operations, <see cref="IPublicKeyServiceFactory"/> for RSA key generation, and <see cref="X509Utils"/>
/// for serialization directly (no shared Tools layer — see the FEATURE-002 plan).
/// </summary>
public class X509PageViewModel : PageViewModelBase
{
    private static readonly FilePickerFileType[] PemCertFileTypes =
    [
        new FilePickerFileType("PEM certificate") { Patterns = ["*.pem", "*.crt", "*.cer"] },
        new FilePickerFileType("All files") { Patterns = ["*"] }
    ];

    private static readonly FilePickerFileType[] DerCertFileTypes =
    [
        new FilePickerFileType("DER certificate") { Patterns = ["*.der", "*.cer", "*.crt"] },
        new FilePickerFileType("All files") { Patterns = ["*"] }
    ];

    private static readonly FilePickerFileType[] PfxFileTypes =
    [
        new FilePickerFileType("PKCS#12 / PFX") { Patterns = ["*.pfx", "*.p12"] },
        new FilePickerFileType("All files") { Patterns = ["*"] }
    ];

    private readonly IX509CertificateServiceFactory _x509Factory;
    private readonly IPublicKeyServiceFactory _publicKeyFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // Primary certificate + its key pair (present when self-signed here or imported from a PFX; the key pair
    // is absent when the certificate was loaded from a bare PEM/DER). Acts as the CA when issuing.
    private X509Certificate? _certificate;
    private AsymmetricCipherKeyPair? _certificateKeyPair;

    // The pending certificate request and the key pair that owns it.
    private Pkcs10CertificationRequest? _csr;
    private AsymmetricCipherKeyPair? _csrKeyPair;

    // The end-entity certificate issued from the CSR by the primary certificate.
    private X509Certificate? _issuedCertificate;

    public X509PageViewModel(
        IX509CertificateServiceFactory x509Factory,
        IPublicKeyServiceFactory publicKeyFactory,
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _x509Factory = x509Factory;
        _publicKeyFactory = publicKeyFactory;
        _fileDialogService = fileDialogService;
        _defaultPaths = defaultPaths.Value;

        GenerateSelfSignedCommand = new AsyncRelayCommand(GenerateSelfSignedAsync);
        InspectCertificateCommand = new RelayCommand(InspectCertificate);
        SaveCertificatePemCommand = new AsyncRelayCommand(SaveCertificatePemAsync);
        SaveCertificateDerCommand = new AsyncRelayCommand(SaveCertificateDerAsync);
        LoadCertificatePemCommand = new AsyncRelayCommand(LoadCertificatePemAsync);
        LoadCertificateDerCommand = new AsyncRelayCommand(LoadCertificateDerAsync);
        ExportPfxCommand = new AsyncRelayCommand(ExportPfxAsync);
        ImportPfxCommand = new AsyncRelayCommand(ImportPfxAsync);

        GenerateCsrCommand = new AsyncRelayCommand(GenerateCsrAsync);
        VerifyCsrCommand = new RelayCommand(VerifyCsr);

        IssueCertificateCommand = new RelayCommand(IssueCertificate);
        ValidateChainCommand = new RelayCommand(ValidateChain);

        UpdateCertificateStatus();
        UpdateCsrStatus();
    }

    // =====================================================================================
    // Shared parameters
    // =====================================================================================

    /// <summary>Distinguished name for the subject (self-signed cert / CSR), RFC 2253 style.</summary>
    public string SubjectDnText { get; set => SetProperty(ref field, value); } = "CN=Enigma Example, O=Enigma, C=CH";

    /// <summary>Validity in days from now; the "not before" is backdated one day to absorb clock skew.</summary>
    public int ValidityDays { get; set => SetProperty(ref field, value); } = 365;

    public string[] KeySizeOptions { get; } = ["2048", "3072", "4096"];

    /// <summary>Selected RSA key size for generated key pairs; defaults to 2048-bit.</summary>
    public int SelectedKeySizeIndex { get; set => SetProperty(ref field, value); }

    public string[] SignatureAlgorithmOptions { get; } =
    [
        SignatureAlgorithms.Sha256WithRsa, SignatureAlgorithms.Sha1WithRsa,
        SignatureAlgorithms.Sha384WithRsa, SignatureAlgorithms.Sha512WithRsa
    ];

    /// <summary>Signature algorithm used to sign certificates and CSRs. Defaults to SHA256withRSA.</summary>
    public int SelectedSignatureAlgorithmIndex { get; set => SetProperty(ref field, value); }

    // Key-usage flags for the self-signed certificate. Defaults describe a CA that can issue and validate.
    public bool UsageDigitalSignature { get; set => SetProperty(ref field, value); } = true;
    public bool UsageKeyEncipherment { get; set => SetProperty(ref field, value); }
    public bool UsageKeyCertSign { get; set => SetProperty(ref field, value); } = true;
    public bool UsageCrlSign { get; set => SetProperty(ref field, value); } = true;

    /// <summary>When set, the self-signed certificate is marked as a CA (BasicConstraints cA=true).</summary>
    public bool IsCa { get; set => SetProperty(ref field, value); } = true;

    /// <summary>Optional comma-separated DNS subject alternative names.</summary>
    public string? SanText { get; set => SetProperty(ref field, value); }

    // =====================================================================================
    // Primary certificate
    // =====================================================================================

    public AsyncRelayCommand GenerateSelfSignedCommand { get; }
    public RelayCommand InspectCertificateCommand { get; }
    public AsyncRelayCommand SaveCertificatePemCommand { get; }
    public AsyncRelayCommand SaveCertificateDerCommand { get; }
    public AsyncRelayCommand LoadCertificatePemCommand { get; }
    public AsyncRelayCommand LoadCertificateDerCommand { get; }
    public AsyncRelayCommand ExportPfxCommand { get; }
    public AsyncRelayCommand ImportPfxCommand { get; }

    public bool HasCertificate { get; private set => SetProperty(ref field, value); }

    public bool HasCertificateKey { get; private set => SetProperty(ref field, value); }

    public string CertificateStatusText { get; private set => SetProperty(ref field, value); } = "";

    public string? CertificatePemText { get; private set => SetProperty(ref field, value); }

    public string? CertificateInfoText { get; private set => SetProperty(ref field, value); }

    public string PfxAlias { get; set => SetProperty(ref field, value); } = "enigma";

    public string? PfxSavePassword { get; set => SetProperty(ref field, value); }

    public bool RevealPfxSavePassword { get; set => SetProperty(ref field, value); }

    public string? PfxLoadPassword { get; set => SetProperty(ref field, value); }

    public bool RevealPfxLoadPassword { get; set => SetProperty(ref field, value); }

    private void UpdateCertificateStatus()
    {
        HasCertificate = _certificate is not null;
        HasCertificateKey = _certificateKeyPair is not null;

        CertificateStatusText = _certificate switch
        {
            null => "No certificate — generate a self-signed one, or load a certificate / PFX.",
            not null when HasCertificateKey => $"Certificate loaded (with private key): {_certificate.SubjectDN}",
            _ => $"Certificate loaded (public only): {_certificate.SubjectDN}"
        };
    }

    private async Task GenerateSelfSignedAsync()
    {
        X509Name subject;
        try
        {
            subject = ParseSubject();
        }
        catch (Exception ex)
        {
            await ShowErrorAsync($"Invalid subject DN: {ex.Message}", "Invalid input");
            return;
        }

        if (ValidityDays <= 0)
        {
            await ShowWarningAsync("Validity (days) must be greater than zero.", "Invalid validity");
            return;
        }

        var keySize = KeySizeBits;
        var signatureAlgorithm = SignatureAlgorithm;
        var keyUsage = BuildKeyUsage();
        var isCa = IsCa;
        GeneralNames? sans;
        try
        {
            sans = BuildSans();
        }
        catch (Exception ex)
        {
            await ShowErrorAsync($"Invalid subject alternative names: {ex.Message}", "Invalid input");
            return;
        }

        await RunBusyAsync(
            "Generating certificate",
            $"Generating a {keySize}-bit key pair and self-signed certificate...",
            async () =>
            {
                var (certificate, keyPair) = await Task.Run(() =>
                {
                    var pair = _publicKeyFactory.CreateRsaService().GenerateKeyPair(keySize);
                    var service = _x509Factory.CreateX509CertificateService(signatureAlgorithm);
                    var cert = service.GenerateSelfSignedCertificate(
                        pair, subject,
                        DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(ValidityDays),
                        keyUsage: keyUsage,
                        basicConstraintsCa: isCa,
                        subjectAlternativeNames: sans);
                    return (cert, pair);
                });

                _certificate = certificate;
                _certificateKeyPair = keyPair;
                CertificatePemText = ToPem(certificate);
                CertificateInfoText = DescribeCertificate(certificate);
                UpdateCertificateStatus();
            },
            "Self-signed certificate generated.");
    }

    private void InspectCertificate()
    {
        if (_certificate is not { } certificate)
        {
            _ = ShowWarningAsync("Generate or load a certificate first.", "No certificate");
            return;
        }

        try
        {
            CertificateInfoText = DescribeCertificate(certificate);
            _ = ShowSuccessAsync("Certificate inspected.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private async Task SaveCertificatePemAsync()
    {
        if (_certificate is not { } certificate)
        {
            await ShowWarningAsync("Generate or load a certificate first.", "No certificate");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Certificate (PEM)", _defaultPaths.Keys, "certificate.pem", "pem", true, PemCertFileTypes);
        if (path is null)
            return;

        await RunBusyAsync(
            "Saving certificate",
            "Writing PEM file...",
            () => Task.Run(() =>
            {
                using var fs = File.Create(path);
                X509Utils.SaveCertificateToPem(certificate, fs);
            }),
            "Certificate saved (PEM).");
    }

    private async Task SaveCertificateDerAsync()
    {
        if (_certificate is not { } certificate)
        {
            await ShowWarningAsync("Generate or load a certificate first.", "No certificate");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Certificate (DER)", _defaultPaths.Keys, "certificate.der", "der", true, DerCertFileTypes);
        if (path is null)
            return;

        await RunBusyAsync(
            "Saving certificate",
            "Writing DER file...",
            () => Task.Run(() =>
            {
                var der = X509Utils.SaveCertificate(certificate);
                File.WriteAllBytes(path, der);
            }),
            "Certificate saved (DER).");
    }

    private async Task LoadCertificatePemAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load Certificate (PEM)", false, _defaultPaths.Keys, null, PemCertFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        await RunBusyAsync(
            "Loading certificate",
            "Reading PEM file...",
            async () =>
            {
                var certificate = await Task.Run(() =>
                {
                    using var fs = File.OpenRead(path);
                    return X509Utils.LoadCertificateFromPem(fs);
                });
                SetLoadedCertificate(certificate);
            },
            "Certificate loaded (PEM).");
    }

    private async Task LoadCertificateDerAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Load Certificate (DER)", false, _defaultPaths.Keys, null, DerCertFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        await RunBusyAsync(
            "Loading certificate",
            "Reading DER file...",
            async () =>
            {
                var certificate = await Task.Run(() =>
                {
                    var der = File.ReadAllBytes(path);
                    return X509Utils.LoadCertificate(der);
                });
                SetLoadedCertificate(certificate);
            },
            "Certificate loaded (DER).");
    }

    private async Task ExportPfxAsync()
    {
        if (_certificate is not { } certificate || _certificateKeyPair is not { } keyPair)
        {
            await ShowWarningAsync(
                "A certificate with its private key is required. Generate a self-signed certificate or import a PFX first.",
                "No private key");
            return;
        }

        var alias = string.IsNullOrWhiteSpace(PfxAlias) ? "enigma" : PfxAlias.Trim();
        var password = PfxSavePassword;
        if (string.IsNullOrEmpty(password))
        {
            await ShowWarningAsync("Enter a password to protect the PFX.", "Missing password");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Export PFX", _defaultPaths.Keys, "certificate.pfx", "pfx", true, PfxFileTypes);
        if (path is null)
            return;

        await RunBusyAsync(
            "Exporting PFX",
            "Writing PKCS#12 file...",
            () => Task.Run(() =>
            {
                var pfx = X509Utils.ExportToPfx(alias, certificate, keyPair.Private, password);
                File.WriteAllBytes(path, pfx);
            }),
            "PFX exported.");
    }

    private async Task ImportPfxAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Import PFX", false, _defaultPaths.Keys, null, PfxFileTypes);
        if (paths.FirstOrDefault() is not { } path)
            return;

        var password = PfxLoadPassword ?? "";
        await RunBusyAsync(
            "Importing PFX",
            "Reading PKCS#12 file...",
            async () =>
            {
                var (certificate, privateKey) = await Task.Run(() =>
                {
                    var data = File.ReadAllBytes(path);
                    return X509Utils.LoadFromPfx(data, password);
                });
                _certificate = certificate;
                _certificateKeyPair = new AsymmetricCipherKeyPair(certificate.GetPublicKey(), privateKey);
                CertificatePemText = ToPem(certificate);
                CertificateInfoText = DescribeCertificate(certificate);
                UpdateCertificateStatus();
            },
            "PFX imported (certificate + private key).");
    }

    private void SetLoadedCertificate(X509Certificate certificate)
    {
        // A bare PEM/DER certificate carries no private key, so it cannot act as an issuer or be exported to PFX.
        _certificate = certificate;
        _certificateKeyPair = null;
        CertificatePemText = ToPem(certificate);
        CertificateInfoText = DescribeCertificate(certificate);
        UpdateCertificateStatus();
    }

    // =====================================================================================
    // CSR (PKCS#10)
    // =====================================================================================

    public AsyncRelayCommand GenerateCsrCommand { get; }
    public RelayCommand VerifyCsrCommand { get; }

    public bool HasCsr { get; private set => SetProperty(ref field, value); }

    public string CsrStatusText { get; private set => SetProperty(ref field, value); } = "";

    public string? CsrPemText { get; private set => SetProperty(ref field, value); }

    public string? CsrVerifyResultText { get; private set => SetProperty(ref field, value); }

    private void UpdateCsrStatus()
    {
        HasCsr = _csr is not null;
        CsrStatusText = _csr is null
            ? "No request — generate a CSR to request a certificate from the CA."
            : "CSR ready — verify it, or issue a certificate from it below.";
    }

    private async Task GenerateCsrAsync()
    {
        X509Name subject;
        try
        {
            subject = ParseSubject();
        }
        catch (Exception ex)
        {
            await ShowErrorAsync($"Invalid subject DN: {ex.Message}", "Invalid input");
            return;
        }

        var keySize = KeySizeBits;
        var signatureAlgorithm = SignatureAlgorithm;

        await RunBusyAsync(
            "Generating CSR",
            $"Generating a {keySize}-bit key pair and signing request...",
            async () =>
            {
                var (csr, keyPair) = await Task.Run(() =>
                {
                    var pair = _publicKeyFactory.CreateRsaService().GenerateKeyPair(keySize);
                    var service = _x509Factory.CreateX509CertificateService(signatureAlgorithm);
                    var request = service.GenerateCsr(pair, subject);
                    return (request, pair);
                });

                _csr = csr;
                _csrKeyPair = keyPair;
                CsrPemText = ToPem(csr);
                CsrVerifyResultText = null;
                UpdateCsrStatus();
            },
            "CSR generated.");
    }

    private void VerifyCsr()
    {
        if (_csr is not { } csr)
        {
            _ = ShowWarningAsync("Generate a CSR first.", "No CSR");
            return;
        }

        try
        {
            var valid = _x509Factory.CreateX509CertificateService(SignatureAlgorithm).VerifyCsr(csr);
            if (valid)
            {
                CsrVerifyResultText = "Valid — the CSR signature matches its public key.";
                _ = ShowSuccessAsync(CsrVerifyResultText, "CSR verified");
            }
            else
            {
                CsrVerifyResultText = "Invalid — the CSR signature does not verify.";
                _ = ShowWarningAsync(CsrVerifyResultText, "CSR rejected");
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // =====================================================================================
    // Issue & validate chain
    // =====================================================================================

    public RelayCommand IssueCertificateCommand { get; }
    public RelayCommand ValidateChainCommand { get; }

    public bool HasIssuedCertificate { get; private set => SetProperty(ref field, value); }

    public string? IssuedPemText { get; private set => SetProperty(ref field, value); }

    public string? IssuedInfoText { get; private set => SetProperty(ref field, value); }

    public string? ValidationResultText { get; private set => SetProperty(ref field, value); }

    private void IssueCertificate()
    {
        if (_certificate is not { } caCertificate || _certificateKeyPair is not { } caKeyPair)
        {
            _ = ShowWarningAsync(
                "An issuer certificate with its private key is required. Generate a self-signed certificate (or import a PFX) first.",
                "No issuer");
            return;
        }

        if (_csr is not { } csr)
        {
            _ = ShowWarningAsync("Generate a CSR first.", "No CSR");
            return;
        }

        if (ValidityDays <= 0)
        {
            _ = ShowWarningAsync("Validity (days) must be greater than zero.", "Invalid validity");
            return;
        }

        try
        {
            GeneralNames? sans = BuildSans();
            var service = _x509Factory.CreateX509CertificateService(SignatureAlgorithm);
            var issued = service.IssueCertificate(
                csr, caKeyPair, caCertificate.SubjectDN,
                DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(ValidityDays),
                keyUsage: KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment,
                basicConstraintsCa: false,
                subjectAlternativeNames: sans);

            _issuedCertificate = issued;
            IssuedPemText = ToPem(issued);
            IssuedInfoText = DescribeCertificate(issued);
            ValidationResultText = null;
            HasIssuedCertificate = true;
            _ = ShowSuccessAsync("End-entity certificate issued from the CSR.", "Done");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private void ValidateChain()
    {
        if (_issuedCertificate is not { } issued)
        {
            _ = ShowWarningAsync("Issue a certificate from the CSR first.", "Nothing to validate");
            return;
        }

        if (_certificate is not { } caCertificate)
        {
            _ = ShowWarningAsync("The issuing certificate is no longer loaded.", "No CA");
            return;
        }

        try
        {
            var service = _x509Factory.CreateX509CertificateService(SignatureAlgorithm);
            var valid = service.ValidateChain(issued, new[] { caCertificate });
            if (valid)
            {
                ValidationResultText = "Valid — the issued certificate chains to the CA and is within its validity period.";
                _ = ShowSuccessAsync(ValidationResultText, "Chain valid");
            }
            else
            {
                ValidationResultText =
                    "Invalid — the chain did not validate. The issuer must be a self-signed CA (CA flag on, KeyCertSign usage) and the certificate must be within its validity period.";
                _ = ShowWarningAsync(ValidationResultText, "Chain invalid");
            }
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // =====================================================================================
    // Helpers
    // =====================================================================================

    private int KeySizeBits => SelectedKeySizeIndex switch
    {
        1 => 3072,
        2 => 4096,
        _ => 2048
    };

    private string SignatureAlgorithm => SelectedSignatureAlgorithmIndex switch
    {
        1 => SignatureAlgorithms.Sha1WithRsa,
        2 => SignatureAlgorithms.Sha384WithRsa,
        3 => SignatureAlgorithms.Sha512WithRsa,
        _ => SignatureAlgorithms.Sha256WithRsa
    };

    private X509Name ParseSubject()
    {
        var dn = (SubjectDnText ?? "").Trim();
        if (dn.Length == 0)
            throw new InvalidOperationException("The subject DN is empty (e.g. \"CN=example.com, O=Acme\").");
        return new X509Name(dn);
    }

    private int? BuildKeyUsage()
    {
        var usage = 0;
        if (UsageDigitalSignature) usage |= KeyUsage.DigitalSignature;
        if (UsageKeyEncipherment) usage |= KeyUsage.KeyEncipherment;
        if (UsageKeyCertSign) usage |= KeyUsage.KeyCertSign;
        if (UsageCrlSign) usage |= KeyUsage.CrlSign;
        return usage == 0 ? null : usage;
    }

    private GeneralNames? BuildSans()
    {
        var names = (SanText ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(name => new GeneralName(GeneralName.DnsName, name))
            .ToArray();

        return names.Length == 0
            ? null
            : GeneralNames.GetInstance(new DerSequence(names));
    }

    private static string DescribeCertificate(X509Certificate certificate)
    {
        var info = X509Utils.GetCertificateInfo(certificate);
        var sb = new StringBuilder();
        sb.Append("Subject:              ").AppendLine(info.Subject);
        sb.Append("Issuer:               ").AppendLine(info.Issuer);
        sb.Append("Serial number:        ").AppendLine(info.SerialNumber.ToString(16));
        sb.Append("Version:              v").Append(info.Version).AppendLine();
        sb.Append("Not before (UTC):     ").AppendLine(info.NotBefore.ToUniversalTime().ToString("u"));
        sb.Append("Not after (UTC):      ").AppendLine(info.NotAfter.ToUniversalTime().ToString("u"));
        sb.Append("Signature algorithm:  ").AppendLine(info.SignatureAlgorithm);
        sb.Append("CA certificate:       ").AppendLine(info.IsCa ? "yes" : "no");
        sb.Append("Currently valid:      ").AppendLine(info.IsValidNow ? "yes" : "no");
        sb.Append("Key usage:            ").AppendLine(FormatKeyUsage(info.KeyUsage));
        sb.Append("Subject alt. names:   ").Append(
            info.SubjectAlternativeNames.Count == 0 ? "(none)" : string.Join(", ", info.SubjectAlternativeNames));
        return sb.ToString();
    }

    // KeyUsage extension bit order (RFC 5280 §4.2.1.3).
    private static readonly string[] KeyUsageNames =
    [
        "Digital Signature", "Non-Repudiation", "Key Encipherment", "Data Encipherment",
        "Key Agreement", "Key Cert Sign", "CRL Sign", "Encipher Only", "Decipher Only"
    ];

    private static string FormatKeyUsage(bool[]? keyUsage)
    {
        if (keyUsage is null)
            return "(not present)";

        var flags = new List<string>();
        for (var i = 0; i < keyUsage.Length && i < KeyUsageNames.Length; i++)
        {
            if (keyUsage[i])
                flags.Add(KeyUsageNames[i]);
        }

        return flags.Count == 0 ? "(none)" : string.Join(", ", flags);
    }

    private static string ToPem(object obj)
    {
        using var writer = new StringWriter();
        var pemWriter = new PemWriter(writer);
        pemWriter.WriteObject(obj);
        writer.Flush();
        return writer.ToString();
    }
}
