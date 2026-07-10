using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Enigma.Cryptography.StreamCiphers;
using Microsoft.Extensions.Options;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's stream cipher module: ChaCha20 (RFC 7539), the original ChaCha20 and Salsa20.
/// Key and nonce are entered in a selectable encoding (UTF-8 / Hex / Base64); data is read from a text box
/// or streamed from a file. Work is delegated to <see cref="IStreamCipherService"/> on a background thread
/// behind the shared progress/cancel overlay (see <see cref="PageViewModelBase"/>).
/// </summary>
public class StreamCipherPageViewModel : PageViewModelBase
{
    private readonly IStreamCipherServiceFactory _serviceFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // Parsed material, populated by ValidateInputs so the command does not re-parse.
    private byte[] _key = [];
    private byte[] _nonce = [];

    public StreamCipherPageViewModel(
        IStreamCipherServiceFactory serviceFactory,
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
        BrowseOutputCommand = new AsyncRelayCommand(BrowseOutputAsync);
        EncryptCommand = new AsyncRelayCommand(() => RunAsync(encrypt: true));
        DecryptCommand = new AsyncRelayCommand(() => RunAsync(encrypt: false));
    }

    public AsyncRelayCommand BrowseInputCommand { get; }
    public AsyncRelayCommand BrowseOutputCommand { get; }
    public AsyncRelayCommand EncryptCommand { get; }
    public AsyncRelayCommand DecryptCommand { get; }

    // Display order matches the dispatch in BuildService (0=ChaCha7539, 1=ChaCha20, 2=Salsa20).
    public string[] AlgorithmOptions { get; } = ["ChaCha20 (RFC 7539)", "ChaCha20 (original)", "Salsa20"];

    public int SelectedAlgorithmIndex { get; set => SetProperty(ref field, value); }

    // --- Key material ---

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the key and nonce text. Defaults to Hex.</summary>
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

    public string? NonceText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                NonceHasError = false;
        }
    }

    public bool NonceHasError { get; set => SetProperty(ref field, value); }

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

    public int SelectedInputEncodingIndex { get; set => SetProperty(ref field, value); }
    public int SelectedOutputEncodingIndex { get; set => SetProperty(ref field, value); } = 2;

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

    public string? OutputFilePath
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                OutputFileHasError = false;
        }
    }

    public bool OutputFileHasError { get; set => SetProperty(ref field, value); }

    private async Task BrowseInputAsync()
    {
        var paths = await _fileDialogService.ShowOpenFileDialogAsync(
            "Select Input File", false, _defaultPaths.Files, "", null);
        if (paths.Any())
            InputFilePath = paths.First();
    }

    private async Task BrowseOutputAsync()
    {
        var path = await _fileDialogService.ShowSaveFileDialogAsync(
            "Save Output File", _defaultPaths.Files, "output.bin", "", true, null);
        if (path is not null)
            OutputFilePath = path;
    }

    private bool ValidateInputs()
    {
        var format = InputEncodingHelper.FromIndex(SelectedKeyEncodingIndex);

        KeyHasError = !TryDecode(KeyText, format, out _key) || _key.Length == 0;
        NonceHasError = !TryDecode(NonceText, format, out _nonce) || _nonce.Length == 0;

        if (ShowFileIo)
        {
            InputHasError = string.IsNullOrWhiteSpace(InputFilePath) || !File.Exists(InputFilePath);
            OutputFileHasError = string.IsNullOrWhiteSpace(OutputFilePath);
        }
        else
        {
            InputHasError = string.IsNullOrEmpty(InputText);
            OutputFileHasError = false;
        }

        return !(KeyHasError || NonceHasError || InputHasError || OutputFileHasError);
    }

    private async Task RunAsync(bool encrypt)
    {
        if (IsBusy) return;
        if (!ValidateInputs())
        {
            await ShowWarningAsync("Please correct the highlighted fields.", "Invalid input");
            return;
        }

        var service = BuildService();

        CipherIo.CipherOperation operation = encrypt
            ? (i, o, p, c) => service.EncryptAsync(i, o, _key, _nonce, p, c)
            : (i, o, p, c) => service.DecryptAsync(i, o, _key, _nonce, p, c);

        await RunCancellableAsync(
            encrypt ? "Encrypting" : "Decrypting",
            async (progress, ct) =>
            {
                if (ShowFileIo)
                {
                    await CipherIo.RunFileAsync(InputFilePath!, OutputFilePath!, operation, progress, ct);
                }
                else
                {
                    var input = InputEncodingHelper.Decode(InputText, InputEncodingHelper.FromIndex(SelectedInputEncodingIndex));
                    var result = await CipherIo.RunBufferedAsync(input, operation, progress, ct);
                    OutputText = InputEncodingHelper.Encode(result, InputEncodingHelper.FromIndex(SelectedOutputEncodingIndex));
                }
            },
            encrypt ? "Encryption complete." : "Decryption complete.");
    }

    private IStreamCipherService BuildService() => SelectedAlgorithmIndex switch
    {
        0 => _serviceFactory.CreateChaCha7539Service(),
        1 => _serviceFactory.CreateChaCha20Service(),
        _ => _serviceFactory.CreateSalsa20Service()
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
