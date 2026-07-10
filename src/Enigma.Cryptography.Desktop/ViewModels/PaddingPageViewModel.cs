using System.Threading.Tasks;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Padding;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Surfaces the library's Padding module: None, PKCS7, ISO 7816-4 and X9.23 block padding. A scheme and a
/// block size are chosen, then a Hex-encoded buffer is padded up to the block size or unpadded back to the
/// original data. Input and output are Hex (padding is a byte-level, small-data operation). ISO 10126 is
/// intentionally omitted — the library's standalone <see cref="IPaddingService"/> cannot supply the
/// SecureRandom that scheme requires (see the phase completion doc / follow-up).
/// </summary>
public class PaddingPageViewModel : PageViewModelBase
{
    private readonly IPaddingServiceFactory _paddingFactory;

    // Parsed input, populated by ValidateInputs so the command does not re-parse.
    private byte[] _input = [];

    public PaddingPageViewModel(
        IPaddingServiceFactory paddingFactory,
        IInfoBarService infoBarService,
        IOverlayService overlayService)
        : base(infoBarService, overlayService)
    {
        _paddingFactory = paddingFactory;

        RunCommand = new AsyncRelayCommand(RunAsync);
    }

    public AsyncRelayCommand RunCommand { get; }

    // Display order maps directly to CreateService (0=None, 1=PKCS7, 2=ISO 7816-4, 3=X9.23).
    public string[] SchemeOptions { get; } = ["None", "PKCS7", "ISO 7816-4", "X9.23"];

    // Defaults to PKCS7 (index 1) — the most widely used scheme.
    public int SelectedSchemeIndex { get; set => SetProperty(ref field, value); } = 1;

    public string[] OperationOptions { get; } = ["Pad", "Unpad"];

    public int SelectedOperationIndex { get; set => SetProperty(ref field, value); }

    /// <summary>Block size in bytes (1–255). Defaults to 16 (a 128-bit block).</summary>
    public int BlockSizeBytes { get; set => SetProperty(ref field, value); } = 16;

    public string? InputHexText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                InputHasError = false;
        }
    }

    public bool InputHasError { get; set => SetProperty(ref field, value); }

    public string? OutputHexText { get; set => SetProperty(ref field, value); }

    private IPaddingService CreateService() => SelectedSchemeIndex switch
    {
        0 => _paddingFactory.CreateNoPaddingService(),
        1 => _paddingFactory.CreatePkcs7Service(),
        2 => _paddingFactory.CreateIso7816Service(),
        _ => _paddingFactory.CreateX923Service()
    };

    private async Task RunAsync()
    {
        if (IsBusy) return;

        if (BlockSizeBytes is < 1 or > 255)
        {
            await ShowWarningAsync("Block size must be between 1 and 255.", "Invalid block size");
            return;
        }

        InputHasError = !TryDecodeHex(InputHexText, out _input);
        if (InputHasError)
        {
            await ShowWarningAsync("Enter valid Hex data.", "Invalid input");
            return;
        }

        var service = CreateService();
        var blockSize = BlockSizeBytes;
        var unpad = SelectedOperationIndex == 1;
        var input = _input;

        await RunBusyAsync(
            unpad ? "Unpadding" : "Padding",
            unpad ? "Removing padding..." : "Applying padding...",
            () =>
            {
                var result = unpad ? service.Unpad(input, blockSize) : service.Pad(input, blockSize);
                OutputHexText = InputEncodingHelper.Encode(result, TextEncodingFormat.Hex);
                return Task.CompletedTask;
            },
            unpad ? "Padding removed." : "Padding applied.");
    }

    private static bool TryDecodeHex(string? text, out byte[] bytes)
    {
        try
        {
            bytes = InputEncodingHelper.Decode(text, TextEncodingFormat.Hex);
            return true;
        }
        catch
        {
            bytes = [];
            return false;
        }
    }
}
