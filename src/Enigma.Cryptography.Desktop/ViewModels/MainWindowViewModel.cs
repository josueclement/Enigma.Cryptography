using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using Carbon.Avalonia.Desktop.Controls.Navigation;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Views;
using Microsoft.Extensions.DependencyInjection;
using PhosphorIconsAvalonia;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Shell view model: owns the navigation rail (built through a DI page factory), the runtime
/// theme toggle, and the Carbon dialog/overlay/info-bar services the main window hosts. Each later
/// phase adds its page as a <see cref="NavigationItem"/> here.
/// </summary>
public class MainWindowViewModel : ObservableObject
{
    private readonly IServiceProvider _services;

    public MainWindowViewModel(
        IServiceProvider services,
        INavigationService navigation,
        IContentDialogService dialogService,
        IOverlayService overlayService,
        IInfoBarService infoBarService)
    {
        _services = services;
        Navigation = navigation;
        DialogService = dialogService;
        OverlayService = overlayService;
        InfoBarService = infoBarService;

        ThemeToggleIcon = IconService.CreateGeometry(Icon.circle_half, IconType.regular);
        ToggleThemeCommand = new RelayCommand(ToggleTheme);

        Navigation.PageFactory = navItem =>
        {
            var page = _services.GetRequiredService(navItem.PageType);
            if (page is not Control ctrl)
                throw new InvalidOperationException($"Page type {navItem.PageType} is not a Control");
            ctrl.DataContext = _services.GetRequiredService(navItem.PageViewModelType);
            return ctrl;
        };

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Home",
            IconData = IconService.CreateGeometry(Icon.house, IconType.regular),
            PageType = typeof(HomePageView),
            PageViewModelType = typeof(HomePageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Block Cipher",
            IconData = IconService.CreateGeometry(Icon.lock_key, IconType.regular),
            PageType = typeof(BlockCipherPageView),
            PageViewModelType = typeof(BlockCipherPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Stream Cipher",
            IconData = IconService.CreateGeometry(Icon.wave_sine, IconType.regular),
            PageType = typeof(StreamCipherPageView),
            PageViewModelType = typeof(StreamCipherPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Hash",
            IconData = IconService.CreateGeometry(Icon.hash, IconType.regular),
            PageType = typeof(HashPageView),
            PageViewModelType = typeof(HashPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "HMAC",
            IconData = IconService.CreateGeometry(Icon.fingerprint, IconType.regular),
            PageType = typeof(HmacPageView),
            PageViewModelType = typeof(HmacPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "KDF",
            IconData = IconService.CreateGeometry(Icon.password, IconType.regular),
            PageType = typeof(KdfPageView),
            PageViewModelType = typeof(KdfPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Data Encoding",
            IconData = IconService.CreateGeometry(Icon.brackets_curly, IconType.regular),
            PageType = typeof(DataEncodingPageView),
            PageViewModelType = typeof(DataEncodingPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Random Bytes",
            IconData = IconService.CreateGeometry(Icon.dice_five, IconType.regular),
            PageType = typeof(RandomBytesPageView),
            PageViewModelType = typeof(RandomBytesPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Padding",
            IconData = IconService.CreateGeometry(Icon.arrows_out_line_horizontal, IconType.regular),
            PageType = typeof(PaddingPageView),
            PageViewModelType = typeof(PaddingPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Stream Tools",
            IconData = IconService.CreateGeometry(Icon.stack, IconType.regular),
            PageType = typeof(StreamToolsPageView),
            PageViewModelType = typeof(StreamToolsPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "OTP",
            IconData = IconService.CreateGeometry(Icon.clock, IconType.regular),
            PageType = typeof(OtpPageView),
            PageViewModelType = typeof(OtpPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Keys",
            IconData = IconService.CreateGeometry(Icon.lock_key_open, IconType.regular),
            PageType = typeof(KeysPageView),
            PageViewModelType = typeof(KeysPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "RSA",
            IconData = IconService.CreateGeometry(Icon.shield_check, IconType.regular),
            PageType = typeof(RsaPageView),
            PageViewModelType = typeof(RsaPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "Post-Quantum",
            IconData = IconService.CreateGeometry(Icon.atom, IconType.regular),
            PageType = typeof(PqcPageView),
            PageViewModelType = typeof(PqcPageViewModel)
        });

        Navigation.Items.Add(new NavigationItem
        {
            Header = "X.509",
            IconData = IconService.CreateGeometry(Icon.certificate, IconType.regular),
            PageType = typeof(X509PageView),
            PageViewModelType = typeof(X509PageViewModel)
        });

        var firstPage = _services.GetRequiredService<HomePageView>();
        firstPage.DataContext = _services.GetRequiredService<HomePageViewModel>();
        Navigation.NavigateToAsync(firstPage).GetAwaiter().GetResult();
    }

    public INavigationService Navigation { get; }
    public IContentDialogService DialogService { get; }
    public IOverlayService OverlayService { get; }
    public IInfoBarService InfoBarService { get; }

    /// <summary>Icon shown on the theme-toggle control in the nav-rail footer.</summary>
    public Geometry ThemeToggleIcon { get; }

    /// <summary>Flips the application theme Light↔Dark at runtime and persists the choice.</summary>
    public IRelayCommand ToggleThemeCommand { get; }

    private void ToggleTheme()
    {
        if (Application.Current is not { } app)
            return;

        var newVariant = app.ActualThemeVariant == ThemeVariant.Dark
            ? ThemeVariant.Light
            : ThemeVariant.Dark;

        app.RequestedThemeVariant = newVariant;
        ConfigurationSetup.SaveTheme(newVariant == ThemeVariant.Light ? "Light" : "Dark");
    }
}
