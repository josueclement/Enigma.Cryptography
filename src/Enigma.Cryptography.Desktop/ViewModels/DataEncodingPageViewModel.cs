using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's DataEncoding module: Base64, Hex and Base32 (RFC 4648). A codec is chosen with a
/// selector and the direction is Encode (raw bytes → encoded text) or Decode (encoded text → raw bytes).
/// When encoding, the raw input comes from a text box in a selectable encoding (UTF-8 / Hex / Base64) or from
/// a file; when decoding, the raw output is shown as Hex or Base64 and can be saved to a file. The library
/// ships no factory for <see cref="IEncodingService"/>, so the three stateless services are created directly.
/// </summary>
public class DataEncodingPageViewModel : PageViewModelBase
{
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // The most recently decoded bytes, kept so Save writes exactly what the decode produced.
    private byte[] _lastDecoded = [];

    public DataEncodingPageViewModel(
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _fileDialogService = fileDialogService;
        _defaultPaths = defaultPaths.Value;

        RunCommand = new AsyncRelayCommand(RunAsync);
        BrowseEncodeInputCommand = new AsyncRelayCommand(BrowseEncodeInputAsync);
        SaveDecodeOutputCommand = new AsyncRelayCommand(SaveDecodeOutputAsync);
    }

    public AsyncRelayCommand RunCommand { get; }
    public AsyncRelayCommand BrowseEncodeInputCommand { get; }
    public AsyncRelayCommand SaveDecodeOutputCommand { get; }

    // --- Codec & direction ---

    // Display order maps directly to CreateCodec (0=Base64, 1=Hex, 2=Base32).
    public string[] CodecOptions { get; } = ["Base64", "Hex", "Base32"];

    public int SelectedCodecIndex { get; set => SetProperty(ref field, value); }

    public string[] DirectionOptions { get; } = ["Encode", "Decode"];

    public int SelectedDirectionIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowEncode));
                OnPropertyChanged(nameof(ShowDecode));
            }
        }
    }

    public bool ShowEncode => SelectedDirectionIndex == 0;
    public bool ShowDecode => SelectedDirectionIndex == 1;

    // --- Encode side (raw bytes in → encoded text out) ---

    public string[] IoModeOptions { get; } = ["Text", "File"];

    public int SelectedEncodeInputSourceIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowEncodeText));
                OnPropertyChanged(nameof(ShowEncodeFile));
            }
        }
    }

    public bool ShowEncodeText => SelectedEncodeInputSourceIndex == 0;
    public bool ShowEncodeFile => SelectedEncodeInputSourceIndex == 1;

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the raw input text when encoding. Defaults to UTF-8.</summary>
    public int SelectedEncodeInputEncodingIndex { get; set => SetProperty(ref field, value); }

    public string? EncodeInputText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                EncodeInputHasError = false;
        }
    }

    public string? EncodeInputFilePath
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                EncodeInputHasError = false;
        }
    }

    public bool EncodeInputHasError { get; set => SetProperty(ref field, value); }

    public string? EncodeOutputText { get; set => SetProperty(ref field, value); }

    // --- Decode side (encoded text in → raw bytes out) ---

    public string? DecodeInputText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                DecodeInputHasError = false;
        }
    }

    public bool DecodeInputHasError { get; set => SetProperty(ref field, value); }

    /// <summary>Encoding used to present decoded bytes; Hex or Base64 only. Defaults to Hex.</summary>
    public string[] DecodeOutputEncodingOptions { get; } = ["Hex", "Base64"];

    public int SelectedDecodeOutputEncodingIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value) && _lastDecoded.Length > 0)
                DecodeOutputText = InputEncodingHelper.Encode(_lastDecoded, DecodeOutputFormat);
        }
    }

    public string? DecodeOutputText { get; set => SetProperty(ref field, value); }

    private TextEncodingFormat DecodeOutputFormat =>
        SelectedDecodeOutputEncodingIndex == 0 ? TextEncodingFormat.Hex : TextEncodingFormat.Base64;

    private IEncodingService CreateCodec() => SelectedCodecIndex switch
    {
        0 => new Base64Service(),
        1 => new HexService(),
        _ => new Base32Service()
    };

    private async Task BrowseEncodeInputAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select Input File", false, _defaultPaths.Files, "", null);
        if (paths.Any())
            EncodeInputFilePath = paths.First();
    }

    private async Task RunAsync()
    {
        if (IsBusy) return;

        if (ShowEncode)
            await EncodeAsync();
        else
            await DecodeAsync();
    }

    private async Task EncodeAsync()
    {
        var fromFile = ShowEncodeFile;
        EncodeInputHasError = fromFile
            ? string.IsNullOrWhiteSpace(EncodeInputFilePath) || !File.Exists(EncodeInputFilePath)
            : string.IsNullOrEmpty(EncodeInputText);

        if (EncodeInputHasError)
        {
            await ShowWarningAsync("Please correct the highlighted fields.", "Invalid input");
            return;
        }

        var codec = CreateCodec();
        var inputText = EncodeInputText;
        var inputEncoding = InputEncodingHelper.FromIndex(SelectedEncodeInputEncodingIndex);
        var filePath = EncodeInputFilePath;

        await RunBusyAsync(
            "Encoding",
            "Encoding data...",
            async () =>
            {
                var data = fromFile
                    ? await Task.Run(() => File.ReadAllBytes(filePath!))
                    : InputEncodingHelper.Decode(inputText, inputEncoding);
                EncodeOutputText = codec.Encode(data);
            },
            "Data encoded.");
    }

    private async Task DecodeAsync()
    {
        DecodeInputHasError = string.IsNullOrEmpty(DecodeInputText);
        if (DecodeInputHasError)
        {
            await ShowWarningAsync("Please correct the highlighted fields.", "Invalid input");
            return;
        }

        var codec = CreateCodec();
        var inputText = DecodeInputText!;

        await RunBusyAsync(
            "Decoding",
            "Decoding data...",
            () =>
            {
                _lastDecoded = codec.Decode(inputText);
                DecodeOutputText = InputEncodingHelper.Encode(_lastDecoded, DecodeOutputFormat);
                return Task.CompletedTask;
            },
            "Data decoded.");
    }

    private async Task SaveDecodeOutputAsync()
    {
        if (_lastDecoded.Length == 0)
        {
            await ShowWarningAsync("Decode some data first.", "Nothing to save");
            return;
        }

        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Decoded Bytes", _defaultPaths.Files, "decoded.bin", "", true, null);
        if (path is null)
            return;

        var bytes = _lastDecoded;
        await RunBusyAsync(
            "Saving",
            "Writing file...",
            async () => await Task.Run(() => File.WriteAllBytes(path, bytes)),
            "File saved.");
    }
}
