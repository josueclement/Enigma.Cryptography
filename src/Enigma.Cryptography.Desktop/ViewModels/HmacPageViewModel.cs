using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.Hmac;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's HMAC module: HMAC-SHA1, HMAC-SHA256 and HMAC-SHA512. The key is entered in a
/// selectable encoding (UTF-8 / Hex / Base64); data is read from a text box or streamed from a file; the
/// resulting code is shown as Hex or Base64. Work is delegated to <see cref="IHmacService"/> on a background
/// thread behind the shared progress/cancel overlay (see <see cref="PageViewModelBase"/>).
/// </summary>
public class HmacPageViewModel : PageViewModelBase
{
    private readonly IHmacServiceFactory _serviceFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // Parsed material, populated by ValidateInputs so the command does not re-parse.
    private byte[] _key = [];

    public HmacPageViewModel(
        IHmacServiceFactory serviceFactory,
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

    // Display order matches the dispatch in BuildService (0=SHA-1, 1=SHA-256, 2=SHA-512).
    public string[] AlgorithmOptions { get; } = ["HMAC-SHA1", "HMAC-SHA256", "HMAC-SHA512"];

    public int SelectedAlgorithmIndex { get; set => SetProperty(ref field, value); } = 1;

    // --- Key material ---

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the key text. Defaults to Hex.</summary>
    public int SelectedKeyEncodingIndex { get; set => SetProperty(ref field, value); } = 1;

    public string? KeyText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                KeyHasError = false;
        }
    }

    public bool KeyHasError { get; set => SetProperty(ref field, value); }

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

    /// <summary>Encoding used to read the input text. Defaults to UTF-8.</summary>
    public int SelectedInputEncodingIndex { get; set => SetProperty(ref field, value); }

    /// <summary>Encoding used to present the code; Hex or Base64 only. Defaults to Hex.</summary>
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
        var format = InputEncodingHelper.FromIndex(SelectedKeyEncodingIndex);
        KeyHasError = !TryDecode(KeyText, format, out _key) || _key.Length == 0;

        InputHasError = ShowFileIo
            ? string.IsNullOrWhiteSpace(InputFilePath) || !File.Exists(InputFilePath)
            : string.IsNullOrEmpty(InputText);

        return !(KeyHasError || InputHasError);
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
        DigestIo.DigestOperation operation = (i, p, c) => service.ComputeHmacAsync(i, p, c);
        var outputFormat = SelectedOutputEncodingIndex == 0 ? TextEncodingFormat.Hex : TextEncodingFormat.Base64;

        await RunCancellableAsync(
            "Computing HMAC",
            async (progress, ct) =>
            {
                byte[] mac;
                if (ShowFileIo)
                {
                    mac = await DigestIo.RunFileAsync(InputFilePath!, operation, progress, ct);
                }
                else
                {
                    var input = InputEncodingHelper.Decode(InputText, InputEncodingHelper.FromIndex(SelectedInputEncodingIndex));
                    mac = await DigestIo.RunBufferedAsync(input, operation, progress, ct);
                }

                OutputText = InputEncodingHelper.Encode(mac, outputFormat);
            },
            "HMAC computed.");
    }

    private IHmacService BuildService() => SelectedAlgorithmIndex switch
    {
        0 => _serviceFactory.CreateHmacSha1Service(_key),
        1 => _serviceFactory.CreateHmacSha256Service(_key),
        _ => _serviceFactory.CreateHmacSha512Service(_key)
    };

    private static bool TryDecode(string? text, TextEncodingFormat format, out byte[] bytes)
    {
        try
        {
            bytes = InputEncodingHelper.Decode(text, format);
            return true;
        }
        catch
        {
            bytes = [];
            return false;
        }
    }
}
