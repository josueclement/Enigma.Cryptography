using Carbon.Avalonia.Desktop.Services;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.Desktop.ViewModels;
using Enigma.Cryptography.Desktop.Views;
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
        /// Registers the main window, every page view (transient) and its view model (singleton).
        /// Each later phase adds its page here.
        /// </summary>
        public void AddPagesAndViewModels()
        {
            _ = services.AddSingleton<MainWindow>();
            _ = services.AddTransient<HomePageView>();

            _ = services.AddSingleton<MainWindowViewModel>();
            _ = services.AddSingleton<HomePageViewModel>();
        }
    }
}
