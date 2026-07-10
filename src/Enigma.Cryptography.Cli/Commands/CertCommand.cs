using System;
using System.Collections.Generic;
using System.CommandLine;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.Utils;
using Enigma.Cryptography.X509;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The <c>cert</c> command group: a small end-to-end X.509 PKI workflow over the library's
/// <see cref="IX509CertificateService"/> and <see cref="X509Utils"/>. <c>self-signed</c> mints an RSA
/// key pair and a self-signed certificate (a CA by default, so it can issue); <c>csr</c> mints a key
/// pair and a PKCS#10 request; <c>issue</c> signs a CSR with a CA cert + key; <c>validate</c> checks a
/// certificate's chain against trusted CA certificate(s) (a failure exits 1); <c>inspect</c> prints a
/// certificate's details. Certificates round-trip as PEM (default) or DER, private keys as PEM
/// (optionally encrypted via <c>--key-password</c>), and a self-signed cert can also be exported to a
/// password-protected PKCS#12 (<c>--pfx</c>). The RSA and X.509 factories are constructed directly (no
/// DI — see the FEATURE-003 plan), mirroring the Desktop app's X.509 page decisions
/// (subject DN, validity, key-usage/SAN defaults, signature algorithm).
/// </summary>
public static class CertCommand
{
    // Stateless library factories — safe to share across invocations.
    private static readonly IPublicKeyServiceFactory PublicKeyFactory = new PublicKeyServiceFactory();
    private static readonly IX509CertificateServiceFactory X509Factory = new X509CertificateServiceFactory();

    private const int MinKeySizeBits = 512;
    private const int DefaultKeySizeBits = 2048;
    private const int DefaultValidityDays = 365;

    private static readonly string[] SignerAlgorithms = ["sha1", "sha256", "sha384", "sha512"];
    private static readonly string[] CertFormats = ["pem", "der"];

    /// <summary>Builds the <c>cert</c> command with its five subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command cert = new(
            "cert",
            "X.509 certificates: self-signed generation, CSR, issuance, chain validation, and inspection.");
        cert.Subcommands.Add(CreateSelfSigned());
        cert.Subcommands.Add(CreateCsr());
        cert.Subcommands.Add(CreateIssue());
        cert.Subcommands.Add(CreateValidate());
        cert.Subcommands.Add(CreateInspect());
        return cert;
    }

    // =====================================================================================
    // self-signed
    // =====================================================================================

    private static Command CreateSelfSigned()
    {
        Option<string> subjectOption = SubjectOption();
        Option<int> validityOption = ValidityDaysOption();
        Option<int> keySizeOption = KeySizeOption();
        Option<string> algoOption = SignerAlgorithmOption();
        Option<bool> caOption = new("--ca")
        {
            Description = "Mark the certificate as a CA (BasicConstraints cA=true) so it can issue. "
                          + "Default true; pass --ca false for an end-entity self-signed certificate.",
            DefaultValueFactory = _ => true
        };
        Option<string?> keyUsageOption = KeyUsageOption();
        Option<string?> sanOption = SanOption();
        Option<string?> outOption = CertOutOption();
        Option<string> formatOption = FormatOption();
        Option<string?> keyOutOption = KeyOutOption();
        Option<string?> keyPasswordOption = KeyPasswordOption("--key-password", "the generated private-key PEM");
        Option<string?> pfxOption = new("--pfx")
        {
            Description = "Also export the certificate + private key to this PKCS#12 (PFX) file (requires --pfx-password)."
        };
        Option<string?> pfxPasswordOption = new("--pfx-password")
        {
            Description = "Password protecting the --pfx file."
        };
        Option<string> pfxAliasOption = new("--pfx-alias")
        {
            Description = "Friendly name for the key entry in the PFX (default \"enigma\").",
            DefaultValueFactory = _ => "enigma"
        };

        Command command = new(
            "self-signed",
            "Generate an RSA key pair and a self-signed X.509 certificate.")
        {
            subjectOption, validityOption, keySizeOption, algoOption, caOption, keyUsageOption, sanOption,
            outOption, formatOption, keyOutOption, keyPasswordOption, pfxOption, pfxPasswordOption, pfxAliasOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                X509Name subject = ParseSubject(parseResult.GetValue(subjectOption)!);
                int validityDays = RequirePositive(parseResult.GetValue(validityOption), "--validity-days");
                int keySize = RequireKeySize(parseResult.GetValue(keySizeOption));
                string signerAlgorithm = SignerAlgorithmFor(parseResult.GetValue(algoOption)!);
                bool isCa = parseResult.GetValue(caOption);
                int? keyUsage = ParseKeyUsage(parseResult.GetValue(keyUsageOption), isCa);
                GeneralNames? sans = BuildSans(parseResult.GetValue(sanOption));

                string? pfxPath = parseResult.GetValue(pfxOption);
                string? pfxPassword = parseResult.GetValue(pfxPasswordOption);
                CommandValidation.RequiredWhen(
                    !string.IsNullOrEmpty(pfxPath), pfxPassword, "--pfx-password", "when --pfx is given");

                AsymmetricCipherKeyPair keyPair = PublicKeyFactory.CreateRsaService().GenerateKeyPair(keySize);
                IX509CertificateService service = X509Factory.CreateX509CertificateService(signerAlgorithm);
                X509Certificate certificate = service.GenerateSelfSignedCertificate(
                    keyPair, subject,
                    DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(validityDays),
                    keyUsage: keyUsage,
                    basicConstraintsCa: isCa,
                    subjectAlternativeNames: sans);

                CertFormat format = ParseFormat(parseResult.GetValue(formatOption)!);
                string? outPath = parseResult.GetValue(outOption);
                string? keyOutPath = parseResult.GetValue(keyOutOption);
                string? keyPassword = parseResult.GetValue(keyPasswordOption);

                Stream? stdout = null;
                try
                {
                    WriteCertificate(certificate, outPath, format, ref stdout);
                    WritePrivateKey(keyPair.Private, keyOutPath, keyPassword, ref stdout);
                    stdout?.Flush();
                }
                finally
                {
                    stdout?.Dispose();
                }

                if (!string.IsNullOrEmpty(pfxPath))
                {
                    string alias = parseResult.GetValue(pfxAliasOption)!;
                    byte[] pfx = X509Utils.ExportToPfx(alias, certificate, keyPair.Private, pfxPassword!);
                    WriteFile(pfxPath!, pfx, "PFX");
                }

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    // =====================================================================================
    // csr
    // =====================================================================================

    private static Command CreateCsr()
    {
        Option<string> subjectOption = SubjectOption();
        Option<int> keySizeOption = KeySizeOption();
        Option<string> algoOption = SignerAlgorithmOption();
        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write the CSR PEM to this file (default: standard output)."
        };
        Option<string?> keyOutOption = KeyOutOption();
        Option<string?> keyPasswordOption = KeyPasswordOption("--key-password", "the generated private-key PEM");

        Command command = new(
            "csr",
            "Generate an RSA key pair and a PKCS#10 certificate signing request (CSR).")
        {
            subjectOption, keySizeOption, algoOption, outOption, keyOutOption, keyPasswordOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                X509Name subject = ParseSubject(parseResult.GetValue(subjectOption)!);
                int keySize = RequireKeySize(parseResult.GetValue(keySizeOption));
                string signerAlgorithm = SignerAlgorithmFor(parseResult.GetValue(algoOption)!);

                AsymmetricCipherKeyPair keyPair = PublicKeyFactory.CreateRsaService().GenerateKeyPair(keySize);
                IX509CertificateService service = X509Factory.CreateX509CertificateService(signerAlgorithm);
                Pkcs10CertificationRequest csr = service.GenerateCsr(keyPair, subject);

                string? outPath = parseResult.GetValue(outOption);
                string? keyOutPath = parseResult.GetValue(keyOutOption);
                string? keyPassword = parseResult.GetValue(keyPasswordOption);

                Stream? stdout = null;
                try
                {
                    WriteToFileOrStdout(outPath, ref stdout, s => WritePem(csr, s), "CSR");
                    WritePrivateKey(keyPair.Private, keyOutPath, keyPassword, ref stdout);
                    stdout?.Flush();
                }
                finally
                {
                    stdout?.Dispose();
                }

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    // =====================================================================================
    // issue
    // =====================================================================================

    private static Command CreateIssue()
    {
        Option<string> csrOption = new("--csr")
        {
            Description = "Path to the PEM PKCS#10 CSR to fulfill.",
            Required = true
        };
        Option<string> caCertOption = new("--ca-cert")
        {
            Description = "Path to the issuing CA certificate (PEM or DER) — supplies the issuer name and public key.",
            Required = true
        };
        Option<string> caKeyOption = new("--ca-key")
        {
            Description = "Path to the CA private key PEM used to sign the issued certificate.",
            Required = true
        };
        Option<string?> caKeyPasswordOption = KeyPasswordOption("--ca-key-password", "the CA private-key PEM");
        Option<int> validityOption = ValidityDaysOption();
        Option<string> algoOption = SignerAlgorithmOption();
        Option<bool> caOption = new("--ca")
        {
            Description = "Mark the issued certificate as a CA (default false — an end-entity certificate).",
            DefaultValueFactory = _ => false
        };
        Option<string?> keyUsageOption = KeyUsageOption();
        Option<string?> sanOption = SanOption();
        Option<string?> outOption = CertOutOption();
        Option<string> formatOption = FormatOption();

        Command command = new(
            "issue",
            "Issue (sign) a certificate from a CSR using a CA certificate and its private key.")
        {
            csrOption, caCertOption, caKeyOption, caKeyPasswordOption, validityOption, algoOption,
            caOption, keyUsageOption, sanOption, outOption, formatOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                Pkcs10CertificationRequest csr = LoadCsr(parseResult.GetValue(csrOption)!);
                X509Certificate caCert = LoadCertificate(parseResult.GetValue(caCertOption)!);
                AsymmetricKeyParameter caPrivateKey = LoadPrivateKey(
                    parseResult.GetValue(caKeyOption)!, parseResult.GetValue(caKeyPasswordOption));
                AsymmetricCipherKeyPair caKeyPair = new(caCert.GetPublicKey(), caPrivateKey);

                int validityDays = RequirePositive(parseResult.GetValue(validityOption), "--validity-days");
                string signerAlgorithm = SignerAlgorithmFor(parseResult.GetValue(algoOption)!);
                bool isCa = parseResult.GetValue(caOption);
                int? keyUsage = ParseKeyUsage(parseResult.GetValue(keyUsageOption), isCa);
                GeneralNames? sans = BuildSans(parseResult.GetValue(sanOption));

                IX509CertificateService service = X509Factory.CreateX509CertificateService(signerAlgorithm);
                X509Certificate issued = service.IssueCertificate(
                    csr, caKeyPair, caCert.SubjectDN,
                    DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(validityDays),
                    keyUsage: keyUsage,
                    basicConstraintsCa: isCa,
                    subjectAlternativeNames: sans);

                CertFormat format = ParseFormat(parseResult.GetValue(formatOption)!);
                string? outPath = parseResult.GetValue(outOption);

                Stream? stdout = null;
                try
                {
                    WriteCertificate(issued, outPath, format, ref stdout);
                    stdout?.Flush();
                }
                finally
                {
                    stdout?.Dispose();
                }

                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    // =====================================================================================
    // validate
    // =====================================================================================

    private static Command CreateValidate()
    {
        Option<string> certOption = new("--cert", "-c")
        {
            Description = "Path to the end-entity certificate to validate (PEM or DER).",
            Required = true
        };
        Option<string[]> caCertOption = new("--ca-cert")
        {
            Description = "Path to a trusted CA certificate (PEM or DER). Repeat for multiple trust anchors.",
            Required = true,
            AllowMultipleArgumentsPerToken = true,
            Arity = ArgumentArity.OneOrMore
        };

        Command command = new(
            "validate",
            "Validate a certificate's chain against trusted CA certificate(s). A failure exits 1.")
        {
            certOption, caCertOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(_ =>
            {
                X509Certificate certificate = LoadCertificate(parseResult.GetValue(certOption)!);

                List<X509Certificate> trusted = new();
                foreach (string path in parseResult.GetValue(caCertOption)!)
                    trusted.Add(LoadCertificate(path));

                IX509CertificateService service = X509Factory.CreateX509CertificateService();
                if (!service.ValidateChain(certificate, trusted))
                    throw new Org.BouncyCastle.Crypto.InvalidCipherTextException(
                        "The certificate chain did not validate against the supplied trust anchor(s).");

                Console.Out.WriteLine("Valid. The certificate chains to a trusted CA and is within its validity period.");
                return Task.CompletedTask;
            }, cancellationToken));

        return command;
    }

    // =====================================================================================
    // inspect
    // =====================================================================================

    private static Command CreateInspect()
    {
        Option<string?> inOption = new("--in", "-i")
        {
            Description = "Read the certificate from this file (PEM or DER). Omit to read from standard input."
        };
        Option<string?> pfxOption = new("--pfx")
        {
            Description = "Read the certificate from this PKCS#12 (PFX) file instead of --in/stdin."
        };
        Option<string?> pfxPasswordOption = new("--pfx-password")
        {
            Description = "Password unlocking the --pfx file (default empty)."
        };

        Command command = new(
            "inspect",
            "Print a human-readable summary of a certificate (subject, issuer, validity, usage, SANs).")
        {
            inOption, pfxOption, pfxPasswordOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                string? inPath = parseResult.GetValue(inOption);
                string? pfxPath = parseResult.GetValue(pfxOption);
                CommandValidation.MutuallyExclusive(
                    ("--in", inPath is not null), ("--pfx", pfxPath is not null));

                X509Certificate certificate;
                if (!string.IsNullOrEmpty(pfxPath))
                {
                    byte[] pfx = ReadFile(pfxPath!);
                    (certificate, _) = X509Utils.LoadFromPfx(pfx, parseResult.GetValue(pfxPasswordOption) ?? "");
                }
                else
                {
                    byte[] bytes = await InputResolver.ResolveAsync(inPath, null, ct);
                    certificate = LoadCertificateFromBytes(bytes);
                }

                Console.Out.WriteLine(DescribeCertificate(certificate));
            }, cancellationToken));

        return command;
    }

    // =====================================================================================
    // Shared options
    // =====================================================================================

    private static Option<string> SubjectOption() => new("--subject", "-s")
    {
        Description = "Subject distinguished name, RFC 2253 style (e.g. \"CN=example.com, O=Acme, C=CH\").",
        Required = true
    };

    private static Option<int> ValidityDaysOption() => new("--validity-days")
    {
        Description = $"Validity period in days from now, back-dated one day for clock skew (default {DefaultValidityDays}).",
        DefaultValueFactory = _ => DefaultValidityDays
    };

    private static Option<int> KeySizeOption() => new("--key-size")
    {
        Description = $"RSA key size in bits (default {DefaultKeySizeBits}, minimum {MinKeySizeBits}).",
        DefaultValueFactory = _ => DefaultKeySizeBits
    };

    private static Option<string> SignerAlgorithmOption()
    {
        Option<string> algoOption = new("--algo", "-a")
        {
            Description = "Signature algorithm: sha1, sha256, sha384, or sha512 (default sha256).",
            DefaultValueFactory = _ => "sha256"
        };
        algoOption.AcceptOnlyFromAmong(SignerAlgorithms);
        return algoOption;
    }

    private static Option<string?> KeyUsageOption() => new("--key-usage")
    {
        Description = "Comma-separated key-usage flags (digitalSignature, nonRepudiation, keyEncipherment, "
                      + "dataEncipherment, keyAgreement, keyCertSign, crlSign, encipherOnly, decipherOnly). "
                      + "Omit for a sensible default based on --ca."
    };

    private static Option<string?> SanOption() => new("--san")
    {
        Description = "Comma-separated DNS subject alternative names (e.g. \"example.com,www.example.com\")."
    };

    private static Option<string?> CertOutOption() => new("--out", "-o")
    {
        Description = "Write the certificate to this file (default: standard output, PEM only)."
    };

    private static Option<string> FormatOption()
    {
        Option<string> formatOption = new("--format", "-f")
        {
            Description = "Certificate output encoding: pem (default) or der. DER requires --out.",
            DefaultValueFactory = _ => "pem"
        };
        formatOption.AcceptOnlyFromAmong(CertFormats);
        return formatOption;
    }

    private static Option<string?> KeyOutOption() => new("--key-out")
    {
        Description = "Write the private key PEM to this file (default: standard output)."
    };

    private static Option<string?> KeyPasswordOption(string optionName, string what) => new(optionName)
    {
        Description = $"Password for {what} (AES-256-CBC). Omit for an unencrypted key."
    };

    // =====================================================================================
    // Parsing / validation helpers
    // =====================================================================================

    private static X509Name ParseSubject(string dn)
    {
        string trimmed = dn.Trim();
        if (trimmed.Length == 0)
            throw new UsageException("The subject DN is empty (e.g. \"CN=example.com, O=Acme\").");

        try
        {
            return new X509Name(trimmed);
        }
        catch (Exception ex)
        {
            throw new UsageException($"Invalid subject DN '{dn}': {ex.Message}");
        }
    }

    private static int RequirePositive(int value, string optionName)
    {
        if (value <= 0)
            throw new UsageException($"{optionName} must be greater than zero.");
        return value;
    }

    private static int RequireKeySize(int value)
    {
        if (value < MinKeySizeBits)
            throw new UsageException($"--key-size must be at least {MinKeySizeBits} bits.");
        return value;
    }

    private static string SignerAlgorithmFor(string token) => token switch
    {
        "sha1" => SignatureAlgorithms.Sha1WithRsa,
        "sha256" => SignatureAlgorithms.Sha256WithRsa,
        "sha384" => SignatureAlgorithms.Sha384WithRsa,
        "sha512" => SignatureAlgorithms.Sha512WithRsa,
        _ => throw new UsageException($"Unknown signature algorithm '{token}'.")
    };

    private static CertFormat ParseFormat(string token) => token switch
    {
        "pem" => CertFormat.Pem,
        "der" => CertFormat.Der,
        _ => throw new UsageException($"Unknown certificate format '{token}'.")
    };

    private static int? ParseKeyUsage(string? spec, bool isCa)
    {
        if (string.IsNullOrWhiteSpace(spec))
            return isCa
                ? KeyUsage.DigitalSignature | KeyUsage.KeyCertSign | KeyUsage.CrlSign
                : KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment;

        int usage = 0;
        foreach (string token in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            usage |= token.ToLowerInvariant() switch
            {
                "digitalsignature" => KeyUsage.DigitalSignature,
                "nonrepudiation" => KeyUsage.NonRepudiation,
                "keyencipherment" => KeyUsage.KeyEncipherment,
                "dataencipherment" => KeyUsage.DataEncipherment,
                "keyagreement" => KeyUsage.KeyAgreement,
                "keycertsign" => KeyUsage.KeyCertSign,
                "crlsign" => KeyUsage.CrlSign,
                "encipheronly" => KeyUsage.EncipherOnly,
                "decipheronly" => KeyUsage.DecipherOnly,
                _ => throw new UsageException($"Unknown key-usage flag '{token}'.")
            };
        }

        return usage == 0 ? null : usage;
    }

    private static GeneralNames? BuildSans(string? san)
    {
        if (string.IsNullOrWhiteSpace(san))
            return null;

        List<Asn1Encodable> names = new();
        foreach (string name in san.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            names.Add(new GeneralName(GeneralName.DnsName, name));

        return names.Count == 0 ? null : GeneralNames.GetInstance(new DerSequence(names.ToArray()));
    }

    // =====================================================================================
    // Load helpers
    // =====================================================================================

    private static X509Certificate LoadCertificate(string path) => LoadCertificateFromBytes(ReadFile(path));

    private static X509Certificate LoadCertificateFromBytes(byte[] bytes)
    {
        try
        {
            if (LooksLikePem(bytes))
            {
                using MemoryStream ms = new(bytes);
                return X509Utils.LoadCertificateFromPem(ms);
            }

            return X509Utils.LoadCertificate(bytes);
        }
        catch (UsageException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new UsageException($"Could not read an X.509 certificate: {ex.Message}");
        }
    }

    private static Pkcs10CertificationRequest LoadCsr(string path)
    {
        using Stream input = OpenRead(path);
        try
        {
            using StreamReader reader = new(
                input, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 1024, leaveOpen: true);
            PemReader pemReader = new(reader);
            return pemReader.ReadObject() switch
            {
                Pkcs10CertificationRequest csr => csr,
                _ => throw new UsageException($"No PKCS#10 CSR found in '{path}'.")
            };
        }
        catch (UsageException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new UsageException($"Could not read a CSR from '{path}': {ex.Message}");
        }
    }

    private static AsymmetricKeyParameter LoadPrivateKey(string path, string? password)
    {
        using Stream input = OpenRead(path);
        return PemUtils.LoadPrivateKey(input, password ?? "");
    }

    // The leading byte distinguishes the two encodings: a PEM file starts with the ASCII '-' of the
    // "-----BEGIN" armor (after an optional UTF-8 BOM / whitespace), while DER starts with the 0x30
    // SEQUENCE tag.
    private static bool LooksLikePem(byte[] bytes)
    {
        int i = 0;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            i = 3;
        while (i < bytes.Length && bytes[i] is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t')
            i++;
        return i < bytes.Length && bytes[i] == (byte)'-';
    }

    // =====================================================================================
    // Write helpers
    // =====================================================================================

    private static void WriteCertificate(X509Certificate certificate, string? outPath, CertFormat format, ref Stream? stdout)
    {
        if (format == CertFormat.Der)
        {
            if (string.IsNullOrEmpty(outPath) || outPath == "-")
                throw new UsageException("DER output cannot be written to standard output; use --out <file> (or --format pem).");

            WriteFile(outPath!, X509Utils.SaveCertificate(certificate), "certificate");
            return;
        }

        WriteToFileOrStdout(outPath, ref stdout, s => X509Utils.SaveCertificateToPem(certificate, s), "certificate");
    }

    private static void WritePrivateKey(AsymmetricKeyParameter privateKey, string? keyOutPath, string? keyPassword, ref Stream? stdout)
    {
        WriteToFileOrStdout(keyOutPath, ref stdout, s =>
        {
            if (string.IsNullOrEmpty(keyPassword))
                PemUtils.SaveKey(privateKey, s);
            else
                PemUtils.SavePrivateKey(privateKey, s, keyPassword!);
        }, "private key");
    }

    private static void WritePem(object obj, Stream output)
    {
        using StreamWriter writer = new(output, Encoding.UTF8, bufferSize: 1024, leaveOpen: true);
        PemWriter pemWriter = new(writer);
        pemWriter.WriteObject(obj);
    }

    private static void WriteToFileOrStdout(string? path, ref Stream? stdout, Action<Stream> write, string label)
    {
        if (!string.IsNullOrEmpty(path) && path != "-")
        {
            try
            {
                using Stream fs = File.Create(path);
                write(fs);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new UsageException($"Cannot write {label} file '{path}': {ex.Message}");
            }

            return;
        }

        stdout ??= Console.OpenStandardOutput();
        write(stdout);
    }

    private static void WriteFile(string path, byte[] data, string label)
    {
        try
        {
            File.WriteAllBytes(path, data);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"Cannot write {label} file '{path}': {ex.Message}");
        }
    }

    private static byte[] ReadFile(string path)
    {
        try
        {
            return File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"Cannot read file '{path}': {ex.Message}");
        }
    }

    private static Stream OpenRead(string path)
    {
        try
        {
            return File.OpenRead(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UsageException($"Cannot read file '{path}': {ex.Message}");
        }
    }

    // =====================================================================================
    // Inspection formatting (mirrors the Desktop X.509 page)
    // =====================================================================================

    private static string DescribeCertificate(X509Certificate certificate)
    {
        CertificateInfo info = X509Utils.GetCertificateInfo(certificate);
        StringBuilder sb = new();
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

        List<string> flags = new();
        for (int i = 0; i < keyUsage.Length && i < KeyUsageNames.Length; i++)
        {
            if (keyUsage[i])
                flags.Add(KeyUsageNames[i]);
        }

        return flags.Count == 0 ? "(none)" : string.Join(", ", flags);
    }

    private enum CertFormat
    {
        Pem,
        Der
    }
}
