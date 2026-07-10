using Carbon.Avalonia.Desktop.Services;
using Enigma.Cryptography.BlockCiphers;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.Desktop.ViewModels;
using Enigma.Cryptography.Desktop.Views;
using Enigma.Cryptography.Hash;
using Enigma.Cryptography.Hmac;
using Enigma.Cryptography.KDF;
using Enigma.Cryptography.Otp;
using Enigma.Cryptography.Padding;
using Enigma.Cryptography.PQC;
using Enigma.Cryptography.PublicKey;
using Enigma.Cryptography.StreamCiphers;
using Enigma.Cryptography.X509;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Enigma.Cryptography.Desktop;

public static class ServiceCollectionExtensions
{
    extension(IServiceCollection services)
    {
        /// <summary>Binds <see cref="DefaultPathsOptions"/> from the loaded configuration.</summary>
        public void AddAppConfiguration(IConfiguration configuration)
        {
            _ = services.Configure<DefaultPathsOptions>(
                configuration.GetSection(DefaultPathsOptions.SectionName));
        }

        /// <summary>Registers the six Carbon.Avalonia.Desktop services as singletons.</summary>
        public void AddCarbonServices()
        {
            _ = services.AddSingleton<IFileDialogService, FileDialogService>();
            _ = services.AddSingleton<IFolderDialogService, FolderDialogService>();
            _ = services.AddSingleton<INavigationService, NavigationService>();
            _ = services.AddSingleton<IContentDialogService, ContentDialogService>();
            _ = services.AddSingleton<IInfoBarService, InfoBarService>();
            _ = services.AddSingleton<IOverlayService, OverlayService>();
        }

        /// <summary>
        /// Registers the library's stateless cryptography factories as singletons so the pages can compose
        /// them directly (no shared Tools layer — see the FEATURE-002 plan). Each later phase adds the
        /// factories its pages need here.
        /// </summary>
        public void AddCryptoFactories()
        {
            _ = services.AddSingleton<IBlockCipherEngineFactory, BlockCipherEngineFactory>();
            _ = services.AddSingleton<IBlockCipherPaddingFactory, BlockCipherPaddingFactory>();
            _ = services.AddSingleton<IBlockCipherParametersFactory, BlockCipherParametersFactory>();
            _ = services.AddSingleton<IBlockCipherServiceFactory, BlockCipherServiceFactory>();
            _ = services.AddSingleton<IStreamCipherServiceFactory, StreamCipherServiceFactory>();
            _ = services.AddSingleton<IHashServiceFactory, HashServiceFactory>();
            _ = services.AddSingleton<IHmacServiceFactory, HmacServiceFactory>();
            _ = services.AddSingleton<IPbkdf2ServiceFactory, Pbkdf2ServiceFactory>();
            _ = services.AddSingleton<IArgon2ServiceFactory, Argon2ServiceFactory>();
            _ = services.AddSingleton<IPaddingServiceFactory, PaddingServiceFactory>();
            _ = services.AddSingleton<IHotpServiceFactory, HotpServiceFactory>();
            _ = services.AddSingleton<ITotpServiceFactory, TotpServiceFactory>();
            _ = services.AddSingleton<IPublicKeyServiceFactory, PublicKeyServiceFactory>();
            _ = services.AddSingleton<IMLDsaServiceFactory, MLDsaServiceFactory>();
            _ = services.AddSingleton<IMLKemServiceFactory, MLKemServiceFactory>();
            _ = services.AddSingleton<IX509CertificateServiceFactory, X509CertificateServiceFactory>();

            // In-memory RSA key material shared between the Keys and RSA pages (see RsaKeyStore).
            _ = services.AddSingleton<RsaKeyStore>();
        }

        /// <summary>
        /// Registers the main window, every page view (transient) and its view model (singleton).
        /// Each later phase adds its page here.
        /// </summary>
        public void AddPagesAndViewModels()
        {
            _ = services.AddSingleton<MainWindow>();
            _ = services.AddTransient<HomePageView>();
            _ = services.AddTransient<BlockCipherPageView>();
            _ = services.AddTransient<StreamCipherPageView>();
            _ = services.AddTransient<HashPageView>();
            _ = services.AddTransient<HmacPageView>();
            _ = services.AddTransient<KdfPageView>();
            _ = services.AddTransient<DataEncodingPageView>();
            _ = services.AddTransient<RandomBytesPageView>();
            _ = services.AddTransient<PaddingPageView>();
            _ = services.AddTransient<StreamToolsPageView>();
            _ = services.AddTransient<OtpPageView>();
            _ = services.AddTransient<KeysPageView>();
            _ = services.AddTransient<RsaPageView>();
            _ = services.AddTransient<PqcPageView>();
            _ = services.AddTransient<X509PageView>();

            _ = services.AddSingleton<MainWindowViewModel>();
            _ = services.AddSingleton<HomePageViewModel>();
            _ = services.AddSingleton<BlockCipherPageViewModel>();
            _ = services.AddSingleton<StreamCipherPageViewModel>();
            _ = services.AddSingleton<HashPageViewModel>();
            _ = services.AddSingleton<HmacPageViewModel>();
            _ = services.AddSingleton<KdfPageViewModel>();
            _ = services.AddSingleton<DataEncodingPageViewModel>();
            _ = services.AddSingleton<RandomBytesPageViewModel>();
            _ = services.AddSingleton<PaddingPageViewModel>();
            _ = services.AddSingleton<StreamToolsPageViewModel>();
            _ = services.AddSingleton<OtpPageViewModel>();
            _ = services.AddSingleton<KeysPageViewModel>();
            _ = services.AddSingleton<RsaPageViewModel>();
            _ = services.AddSingleton<PqcPageViewModel>();
            _ = services.AddSingleton<X509PageViewModel>();
        }
    }
}
