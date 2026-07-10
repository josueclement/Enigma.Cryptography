using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.Hash;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's hash module: MD5, SHA-1, SHA-256, SHA-512 and SHA-3 (224/256/384/512).
/// Data is read from a text box (in a selectable encoding) or streamed from a file; the resulting digest
/// is shown as Hex or Base64. Work is delegated to <see cref="IHashService"/> on a background thread behind
/// the shared progress/cancel overlay (see <see cref="PageViewModelBase"/>).
/// </summary>
public class HashPageViewModel : PageViewModelBase
{
    private readonly IHashServiceFactory _serviceFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    public HashPageViewModel(
        IHashServiceFactory serviceFactory,
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _serviceFactory = serviceFactory;
        _fileDialogService = fileDialogService;
        _defaultPaths = defaultPaths.Value;

        BrowseInputCommand = new AsyncRelayCommand(BrowseInputAsync);
        ComputeCommand = new AsyncRelayCommand(ComputeAsync);
    }

    public AsyncRelayCommand BrowseInputCommand { get; }
    public AsyncRelayCommand ComputeCommand { get; }

    // Display order matches the dispatch in BuildService (0=MD5, 1=SHA-1, 2=SHA-256, 3=SHA-512, 4=SHA-3).
    public string[] AlgorithmOptions { get; } = ["MD5", "SHA-1", "SHA-256", "SHA-512", "SHA-3"];

    // Defaults to SHA-256 (index 2) — the common modern choice, rather than leading with MD5.
    public int SelectedAlgorithmIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                OnPropertyChanged(nameof(ShowSha3BitLength));
        }
    } = 2;

    /// <summary>SHA-3 output sizes; only relevant when SHA-3 is selected.</summary>
    public string[] Sha3BitLengthOptions { get; } = ["224", "256", "384", "512"];

    // Display order matches the dispatch in BuildService (0=224, 1=256, 2=384, 3=512). Defaults to 512.
    public int SelectedSha3BitLengthIndex { get; set => SetProperty(ref field, value); } = 3;

    public bool ShowSha3BitLength => SelectedAlgorithmIndex == 4;

    // --- Input / output ---

    public string[] IoModeOptions { get; } = ["Text", "File"];

    public int SelectedIoModeIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowTextIo));
                OnPropertyChanged(nameof(ShowFileIo));
            }
        }
    }

    public bool ShowTextIo => SelectedIoModeIndex == 0;
    public bool ShowFileIo => SelectedIoModeIndex == 1;

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the input text. Defaults to UTF-8.</summary>
    public int SelectedInputEncodingIndex { get; set => SetProperty(ref field, value); }

    /// <summary>Encoding used to present the digest; Hex or Base64 only. Defaults to Hex.</summary>
    public string[] DigestEncodingOptions { get; } = ["Hex", "Base64"];

    public int SelectedOutputEncodingIndex { get; set => SetProperty(ref field, value); }

    public string? InputText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                InputHasError = false;
        }
    }

    public bool InputHasError { get; set => SetProperty(ref field, value); }

    public string? OutputText { get; set => SetProperty(ref field, value); }

    public string? InputFilePath
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                InputHasError = false;
        }
    }

    private async Task BrowseInputAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select Input File", false, _defaultPaths.Files, "", null);
        if (paths.Any())
            InputFilePath = paths.First();
    }

    private bool ValidateInputs()
    {
        InputHasError = ShowFileIo
            ? string.IsNullOrWhiteSpace(InputFilePath) || !File.Exists(InputFilePath)
            : string.IsNullOrEmpty(InputText);

        return !InputHasError;
    }

    private async Task ComputeAsync()
    {
        if (IsBusy) return;
        if (!ValidateInputs())
        {
            await ShowWarningAsync("Please correct the highlighted fields.", "Invalid input");
            return;
        }

        var service = BuildService();
        DigestIo.DigestOperation operation = (i, p, c) => service.HashAsync(i, p, c);
        var outputFormat = SelectedOutputEncodingIndex == 0 ? TextEncodingFormat.Hex : TextEncodingFormat.Base64;

        await RunCancellableAsync(
            "Hashing",
            async (progress, ct) =>
            {
                byte[] digest;
                if (ShowFileIo)
                {
                    digest = await DigestIo.RunFileAsync(InputFilePath!, operation, progress, ct);
                }
                else
                {
                    var input = InputEncodingHelper.Decode(InputText, InputEncodingHelper.FromIndex(SelectedInputEncodingIndex));
                    digest = await DigestIo.RunBufferedAsync(input, operation, progress, ct);
                }

                OutputText = InputEncodingHelper.Encode(digest, outputFormat);
            },
            "Hash computed.");
    }

    private IHashService BuildService() => SelectedAlgorithmIndex switch
    {
        0 => _serviceFactory.CreateMd5Service(),
        1 => _serviceFactory.CreateSha1Service(),
        2 => _serviceFactory.CreateSha256Service(),
        3 => _serviceFactory.CreateSha512Service(),
        _ => _serviceFactory.CreateSha3Service(Sha3BitLength)
    };

    // Display order matches Sha3BitLengthOptions (0=224, 1=256, 2=384, 3=512).
    private int Sha3BitLength => SelectedSha3BitLengthIndex switch
    {
        0 => 224,
        1 => 256,
        2 => 384,
        _ => 512
    };
}
