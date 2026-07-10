using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using Carbon.Avalonia.Desktop.Controls;
using Carbon.Avalonia.Desktop.Controls.InfoBar;
using Carbon.Avalonia.Desktop.Services;

namespace Enigma.Cryptography.Desktop.Tests.Fakes;

/// <summary>
/// Headless <see cref="IFileDialogService"/> double. Every dialog "cancels" (open returns no files,
/// save returns null), so the view-model dialog paths early-return without touching the filesystem or
/// Avalonia storage. Construction / synchronous-property tests never invoke these members.
/// </summary>
internal sealed class FakeFileDialogService : IFileDialogService
{
    public IStorageProvider? StorageProvider => null;

    public void SetStorageProvider(IStorageProvider storageProvider)
    {
        // No storage provider is needed in a headless test run.
    }

    public Task<IReadOnlyList<IStorageFile>> ShowOpenFileDialogAsync(FilePickerOpenOptions options)
        => Task.FromResult<IReadOnlyList<IStorageFile>>([]);

    public Task<IStorageFile?> ShowSaveFileDialogAsync(FilePickerSaveOptions options)
        => Task.FromResult<IStorageFile?>(null);
}

/// <summary>
/// Headless <see cref="IInfoBarService"/> double. <see cref="ShowAsync"/> deliberately does not invoke
/// the <c>configure</c> action, so no Avalonia InfoBar control is ever built.
/// </summary>
internal sealed class FakeInfoBarService : IInfoBarService
{
    public void RegisterHost(InfoBar infoBar)
    {
        // No host is registered in a headless test run.
    }

    public Task ShowAsync(Action<InfoBar>? configure = null) => Task.CompletedTask;

    public Task HideAsync() => Task.CompletedTask;
}

/// <summary>
/// Headless <see cref="IOverlayService"/> double. Showing/hiding is a no-op, so the overlay content
/// control passed by <see cref="Enigma.Cryptography.Desktop.ViewModels.PageViewModelBase"/> is never
/// attached to a visual tree.
/// </summary>
internal sealed class FakeOverlayService : IOverlayService
{
    public void RegisterHost(Overlay presenter)
    {
        // No host is registered in a headless test run.
    }

    public Task ShowAsync(Control control) => Task.CompletedTask;

    public Task HideAsync() => Task.CompletedTask;
}
