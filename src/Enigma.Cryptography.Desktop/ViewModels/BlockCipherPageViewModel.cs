using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.BlockCiphers;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Models;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Paddings;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's block cipher module: 12 algorithms × 4 modes (ECB / CBC / SIC-CTR / GCM),
/// with a padding scheme for the padded modes (ECB / CBC) and a MAC size + optional AAD for GCM. Key,
/// IV/nonce and AAD are entered in a selectable encoding (UTF-8 / Hex / Base64); data is read from a text
/// box or streamed from a file. All work is delegated to <see cref="IBlockCipherService"/> on a background
/// thread behind the shared progress/cancel overlay (see <see cref="PageViewModelBase"/>).
/// </summary>
public class BlockCipherPageViewModel : PageViewModelBase
{
    private readonly IBlockCipherEngineFactory _engineFactory;
    private readonly IBlockCipherPaddingFactory _paddingFactory;
    private readonly IBlockCipherParametersFactory _parametersFactory;
    private readonly IBlockCipherServiceFactory _serviceFactory;
    private readonly IFileDialogService _fileDialogService;
    private readonly DefaultPathsOptions _defaultPaths;

    // Parsed material, populated by ValidateInputs so the command does not re-parse.
    private byte[] _key = [];
    private byte[] _iv = [];
    private byte[] _aad = [];
    private int _macSize = 128;

    public BlockCipherPageViewModel(
        IBlockCipherEngineFactory engineFactory,
        IBlockCipherPaddingFactory paddingFactory,
        IBlockCipherParametersFactory parametersFactory,
        IBlockCipherServiceFactory serviceFactory,
        IFileDialogService fileDialogService,
        IInfoBarService infoBarService,
        IOverlayService overlayService,
        IOptions<DefaultPathsOptions> defaultPaths)
        : base(infoBarService, overlayService)
    {
        _engineFactory = engineFactory;
        _paddingFactory = paddingFactory;
        _parametersFactory = parametersFactory;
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

    // --- Algorithm / mode / padding selectors ---

    // Display order matches EngineFromIndex.
    public string[] AlgorithmOptions { get; } =
    [
        "AES", "Serpent", "Camellia", "Twofish", "Blowfish", "DES",
        "Triple DES", "CAST-128", "IDEA", "SEED", "ARIA", "SM4"
    ];

    public int SelectedAlgorithmIndex { get; set => SetProperty(ref field, value); }

    // Display order matches the mode dispatch in BuildService / BuildParameters (0=ECB, 1=CBC, 2=SIC, 3=GCM).
    public string[] ModeOptions { get; } = ["ECB", "CBC", "SIC (CTR)", "GCM"];

    public int SelectedModeIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowPadding));
                OnPropertyChanged(nameof(ShowIv));
                OnPropertyChanged(nameof(ShowGcmParams));
            }
        }
    }

    // Display order matches PaddingFromIndex.
    public string[] PaddingOptions { get; } = ["PKCS7", "ISO 7816-4", "ISO 10126", "X9.23"];

    public int SelectedPaddingIndex { get; set => SetProperty(ref field, value); }

    /// <summary>Padding applies only to the padded modes (ECB / CBC).</summary>
    public bool ShowPadding => SelectedModeIndex is 0 or 1;

    /// <summary>Every mode except ECB needs an IV / nonce.</summary>
    public bool ShowIv => SelectedModeIndex is not 0;

    /// <summary>MAC size + optional AAD are GCM-only.</summary>
    public bool ShowGcmParams => SelectedModeIndex is 3;

    // --- Key material ---

    public string[] EncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the key, IV/nonce and AAD text. Defaults to Hex.</summary>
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

    public string? IvText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                IvHasError = false;
        }
    }

    public bool IvHasError { get; set => SetProperty(ref field, value); }

    /// <summary>Optional additional authenticated data for GCM.</summary>
    public string? AadText { get; set => SetProperty(ref field, value); }

    public int? GcmMacSizeBits { get; set => SetProperty(ref field, value); } = 128;

    public bool GcmMacSizeHasError { get; set => SetProperty(ref field, value); }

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
        IvHasError = ShowIv && (!TryDecode(IvText, format, out _iv) || _iv.Length == 0);

        if (ShowGcmParams)
        {
            // AAD is optional; an empty box is valid (no associated data).
            _ = TryDecode(AadText, format, out _aad);

            // Reject an out-of-range MAC size instead of silently coercing it to 128.
            if (GcmMacSizeBits is { } macBits && GcmMacSize.IsValid(macBits))
            {
                _macSize = macBits;
                GcmMacSizeHasError = false;
            }
            else
            {
                GcmMacSizeHasError = true;
            }
        }
        else
        {
            _aad = [];
            GcmMacSizeHasError = false;
        }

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

        return !(KeyHasError || IvHasError || InputHasError || OutputFileHasError || GcmMacSizeHasError);
    }

    private async Task RunAsync(bool encrypt)
    {
        if (IsBusy) return;
        if (!ValidateInputs())
        {
            await ShowWarningAsync(
                GcmMacSizeHasError ? GcmMacSize.RangeDescription : "Please correct the highlighted fields.",
                "Invalid input");
            return;
        }

        var service = BuildService();
        var parameters = BuildParameters();

        CipherIo.CipherOperation operation = encrypt
            ? (i, o, p, c) => service.EncryptAsync(i, o, parameters, p, c)
            : (i, o, p, c) => service.DecryptAsync(i, o, parameters, p, c);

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

    private IBlockCipherService BuildService()
    {
        Func<IBlockCipher> engine = EngineFromIndex(SelectedAlgorithmIndex);
        Func<IBlockCipherPadding> padding = PaddingFromIndex(SelectedPaddingIndex);

        return SelectedModeIndex switch
        {
            0 => _serviceFactory.CreateEcbService(engine, padding),
            1 => _serviceFactory.CreateCbcService(engine, padding),
            2 => _serviceFactory.CreateSicService(engine),
            3 => _serviceFactory.CreateGcmService(engine),
            _ => throw new InvalidOperationException("Unknown cipher mode.")
        };
    }

    private ICipherParameters BuildParameters()
        => SelectedModeIndex switch
        {
            0 => _parametersFactory.CreateEcbParameters(_key),
            1 => _parametersFactory.CreateCbcParameters(_key, _iv),
            2 => _parametersFactory.CreateSicParameters(_key, _iv),
            3 => _aad.Length > 0
                ? _parametersFactory.CreateGcmParameters(_key, _iv, _aad, _macSize)
                : _parametersFactory.CreateGcmParameters(_key, _iv, _macSize),
            _ => throw new InvalidOperationException("Unknown cipher mode.")
        };

    private Func<IBlockCipher> EngineFromIndex(int index) => index switch
    {
        0 => _engineFactory.CreateAesEngine,
        1 => _engineFactory.CreateSerpentEngine,
        2 => _engineFactory.CreateCamelliaEngine,
        3 => _engineFactory.CreateTwofishEngine,
        4 => _engineFactory.CreateBlowfishEngine,
        5 => _engineFactory.CreateDesEngine,
        6 => _engineFactory.CreateTripleDesEngine,
        7 => _engineFactory.CreateCast5Engine,
        8 => _engineFactory.CreateIdeaEngine,
        9 => _engineFactory.CreateSeedEngine,
        10 => _engineFactory.CreateAriaEngine,
        _ => _engineFactory.CreateSm4Engine
    };

    private Func<IBlockCipherPadding> PaddingFromIndex(int index) => index switch
    {
        0 => _paddingFactory.CreatePkcs7Padding,
        1 => _paddingFactory.CreateIso7816Padding,
        2 => _paddingFactory.CreateIso10126Padding,
        _ => _paddingFactory.CreateX923Padding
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
