using System;
using Enigma.Cryptography.BlockCiphers;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.Desktop.Tests.Fakes;
using Enigma.Cryptography.Desktop.ViewModels;
using Enigma.Cryptography.Hash;
using Enigma.Cryptography.Hmac;
using Enigma.Cryptography.KDF;
using Enigma.Cryptography.Otp;
using Enigma.Cryptography.Padding;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.StreamCiphers;
using Enigma.Cryptography.X509;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Desktop.Tests.Support;

/// <summary>
/// Builds the desktop page view models for tests, wiring the headless Carbon service fakes together with
/// the same concrete core-library crypto factories the app registers in its DI container
/// (<c>ServiceCollectionExtensions.AddCryptoFactories</c>), a default <see cref="DefaultPathsOptions"/> and,
/// where needed, a real <see cref="RsaKeyStore"/>. No Avalonia <c>Application</c> is created — the view
/// models are constructed and their plain properties read/set only.
/// </summary>
internal static class PageViewModelFactory
{
    // A single 2048-bit RSA key pair generated once and shared across tests: RSA key generation is
    // relatively expensive, and every test only needs a valid, immutable pair (its contents never matter).
    private static readonly Lazy<AsymmetricCipherKeyPair> LazyRsaKeyPair =
        new(() => new PublicKeyServiceFactory().CreateRsaService().GenerateKeyPair(2048));

    /// <summary>A valid, shared RSA key pair for tests that need real BouncyCastle key material.</summary>
    public static AsymmetricCipherKeyPair CreateRsaKeyPair() => LazyRsaKeyPair.Value;

    /// <summary>An <see cref="IOptions{TOptions}"/> wrapping default (empty) paths.</summary>
    public static IOptions<DefaultPathsOptions> Options()
        => Microsoft.Extensions.Options.Options.Create(new DefaultPathsOptions());

    public static BlockCipherPageViewModel BlockCipher() => new(
        new BlockCipherEngineFactory(),
        new BlockCipherPaddingFactory(),
        new BlockCipherParametersFactory(),
        new BlockCipherServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static StreamCipherPageViewModel StreamCipher() => new(
        new StreamCipherServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static HashPageViewModel Hash() => new(
        new HashServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static HmacPageViewModel Hmac() => new(
        new HmacServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static KdfPageViewModel Kdf() => new(
        new Pbkdf2ServiceFactory(),
        new Argon2ServiceFactory(),
        new FakeInfoBarService(),
        new FakeOverlayService());

    public static DataEncodingPageViewModel DataEncoding() => new(
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static RandomBytesPageViewModel RandomBytes() => new(
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static PaddingPageViewModel Padding() => new(
        new PaddingServiceFactory(),
        new FakeInfoBarService(),
        new FakeOverlayService());

    public static StreamToolsPageViewModel StreamTools() => new(
        new FakeInfoBarService(),
        new FakeOverlayService());

    public static OtpPageViewModel Otp()
    {
        // HOTP depends on the HMAC factory, and TOTP depends on the HOTP factory (mirrors the app's DI wiring).
        var hotpFactory = new HotpServiceFactory(new HmacServiceFactory());
        var totpFactory = new TotpServiceFactory(hotpFactory);
        return new OtpPageViewModel(
            hotpFactory,
            totpFactory,
            new FakeInfoBarService(),
            new FakeOverlayService());
    }

    public static KeysPageViewModel Keys(RsaKeyStore keyStore) => new(
        new PublicKeyServiceFactory(),
        new FakeFileDialogService(),
        keyStore,
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static KeysPageViewModel Keys() => Keys(new RsaKeyStore());

    public static RsaPageViewModel Rsa() => new(
        new PublicKeyServiceFactory(),
        new RsaKeyStore(),
        new FakeInfoBarService(),
        new FakeOverlayService());

    public static PqcPageViewModel Pqc() => new(
        new MLDsaServiceFactory(),
        new MLKemServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());

    public static X509PageViewModel X509() => new(
        new X509CertificateServiceFactory(),
        new PublicKeyServiceFactory(),
        new FakeFileDialogService(),
        new FakeInfoBarService(),
        new FakeOverlayService(),
        Options());
}
