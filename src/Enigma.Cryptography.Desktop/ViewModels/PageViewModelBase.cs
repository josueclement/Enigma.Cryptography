using System;
using System.Threading;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Controls.InfoBar;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using Enigma.Cryptography.Desktop.Controls;
using Enigma.Cryptography.Desktop.Helpers;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Base view model for the crypto pages, capturing the shared "one in-flight operation" pattern:
/// an <see cref="IsBusy"/> guard, an overlay while work runs on a background thread, and info-bar
/// feedback on success / cancellation / error. Pages call <see cref="RunBusyAsync"/> for
/// indeterminate work or <see cref="RunCancellableAsync"/> for progress-reporting, cancellable work,
/// and use the <see cref="ShowSuccessAsync"/> / <see cref="ShowWarningAsync"/> /
/// <see cref="ShowErrorAsync"/> helpers directly for one-off notifications.
/// </summary>
public abstract class PageViewModelBase : ObservableObject
{
    protected PageViewModelBase(IInfoBarService infoBarService, IOverlayService overlayService)
    {
        InfoBarService = infoBarService;
        OverlayService = overlayService;
    }

    protected IInfoBarService InfoBarService { get; }
    protected IOverlayService OverlayService { get; }

    private bool _isBusy;

    /// <summary>True while an operation is running; guards against concurrent operations on the page.</summary>
    public bool IsBusy
    {
        get => _isBusy;
        set => SetProperty(ref _isBusy, value);
    }

    protected Task ShowSuccessAsync(string message, string title = "Success")
        => InfoBarService.ShowAsync(bar =>
        {
            bar.Title = title;
            bar.Message = message;
            bar.Severity = InfoBarSeverity.Success;
        });

    protected Task ShowWarningAsync(string message, string title = "Warning")
        => InfoBarService.ShowAsync(bar =>
        {
            bar.Title = title;
            bar.Message = message;
            bar.Severity = InfoBarSeverity.Warning;
        });

    protected Task ShowErrorAsync(string message, string title = "Error")
        => InfoBarService.ShowAsync(bar =>
        {
            bar.Title = title;
            bar.Message = message;
            bar.Severity = InfoBarSeverity.Error;
        });

    /// <summary>
    /// Runs <paramref name="operation"/> behind an indeterminate overlay, guarding <see cref="IsBusy"/>
    /// and surfacing success / error through the info bar. Intended for CPU-bound work (key generation,
    /// small-data operations) with no meaningful progress percentage.
    /// </summary>
    protected async Task RunBusyAsync(
        string overlayTitle,
        string overlayMessage,
        Func<Task> operation,
        string successMessage)
    {
        if (IsBusy) return;

        IsBusy = true;
        await OverlayService.ShowAsync(new ProgressOverlayCard
        {
            Title = overlayTitle,
            Message = overlayMessage,
            IsIndeterminate = true
        });

        try
        {
            await operation();
            await OverlayService.HideAsync();
            await ShowSuccessAsync(successMessage);
        }
        catch (OperationCanceledException)
        {
            await OverlayService.HideAsync();
            await ShowWarningAsync("The operation was cancelled.", "Cancelled");
        }
        catch (Exception ex)
        {
            await OverlayService.HideAsync();
            await ShowErrorAsync(ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Runs <paramref name="operation"/> behind a determinate overlay with a Cancel button, guarding
    /// <see cref="IsBusy"/> and surfacing success / cancellation / error through the info bar. The
    /// operation receives an <see cref="IProgress{T}"/> expecting a 0-100 percentage (the caller maps
    /// the library's per-chunk byte deltas to a percentage) and a <see cref="CancellationToken"/>.
    /// </summary>
    protected async Task RunCancellableAsync(
        string overlayTitle,
        Func<IProgress<int>, CancellationToken, Task> operation,
        string successMessage)
    {
        if (IsBusy) return;

        IsBusy = true;
        using var cts = new CancellationTokenSource();
        var card = ProgressOverlayFactory.CreateCancellable(overlayTitle, cts);
        await OverlayService.ShowAsync(card);
        var progress = new Progress<int>(p => card.Progress = p);

        try
        {
            await operation(progress, cts.Token);
            await OverlayService.HideAsync();
            await ShowSuccessAsync(successMessage);
        }
        catch (OperationCanceledException)
        {
            await OverlayService.HideAsync();
            await ShowWarningAsync("The operation was cancelled.", "Cancelled");
        }
        catch (Exception ex)
        {
            await OverlayService.HideAsync();
            await ShowErrorAsync(ex.Message);
        }
        finally
        {
            IsBusy = false;
        }
    }
}
