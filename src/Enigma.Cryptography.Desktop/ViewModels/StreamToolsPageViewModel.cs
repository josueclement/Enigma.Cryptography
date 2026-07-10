using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using Carbon.Avalonia.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Extensions;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Developer-oriented page for the library's <c>StreamExtensions</c>. It builds and inspects
/// Length-Value / Tag-Length-Value containers (<see cref="StreamExtensionsLengthValue"/> /
/// <see cref="StreamExtensionsTagLengthValue"/>) and round-trips the typed primitive read/write helpers
/// (<c>WriteInt</c>/<c>ReadInt</c>, <c>WriteLong</c>, <c>WriteBool</c>, <c>WriteFloat</c>, …). All work is
/// small and in-memory, so it runs inline (no overlay); errors surface through the info bar.
/// </summary>
public class StreamToolsPageViewModel : PageViewModelBase
{
    public StreamToolsPageViewModel(
        IInfoBarService infoBarService,
        IOverlayService overlayService)
        : base(infoBarService, overlayService)
    {
        AddEntryCommand = new RelayCommand(AddEntry);
        RemoveEntryCommand = new RelayCommand<StreamEntryViewModel>(RemoveEntry);
        BuildCommand = new RelayCommand(Build);
        InspectCommand = new RelayCommand(Inspect);
        EncodeTypedCommand = new RelayCommand(EncodeTyped);
        DecodeTypedCommand = new RelayCommand(DecodeTyped);

        AddEntry();
    }

    public RelayCommand AddEntryCommand { get; }
    public RelayCommand<StreamEntryViewModel> RemoveEntryCommand { get; }
    public RelayCommand BuildCommand { get; }
    public RelayCommand InspectCommand { get; }
    public RelayCommand EncodeTypedCommand { get; }
    public RelayCommand DecodeTypedCommand { get; }

    // --- Framing (shared by Build and Inspect) ---

    public string[] FramingOptions { get; } = ["Length-Value", "Tag-Length-Value"];

    public int SelectedFramingIndex
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
            {
                OnPropertyChanged(nameof(ShowTag));
                foreach (var entry in Entries)
                    entry.ShowTag = ShowTag;
            }
        }
    }

    /// <summary>True when Tag-Length-Value framing is selected (entries carry a tag).</summary>
    public bool ShowTag => SelectedFramingIndex == 1;

    // --- Build ---

    public ObservableCollection<StreamEntryViewModel> Entries { get; } = [];

    public string? BuildOutputText { get; set => SetProperty(ref field, value); }

    private void AddEntry()
    {
        var entry = new StreamEntryViewModel { ShowTag = ShowTag };
        entry.RemoveCommand = new RelayCommand(() => Entries.Remove(entry));
        Entries.Add(entry);
    }

    private void RemoveEntry(StreamEntryViewModel? entry)
    {
        if (entry is not null)
            Entries.Remove(entry);
    }

    private void Build()
    {
        if (Entries.Count == 0)
        {
            _ = ShowWarningAsync("Add at least one entry.", "Nothing to build");
            return;
        }

        try
        {
            var tlv = ShowTag;
            using var ms = new MemoryStream();
            foreach (var entry in Entries)
            {
                var value = InputEncodingHelper.Decode(
                    entry.ValueText, InputEncodingHelper.FromIndex(entry.SelectedValueEncodingIndex));

                if (tlv)
                {
                    if (entry.Tag is < 0 or > ushort.MaxValue)
                        throw new FormatException($"Tag {entry.Tag} is out of range (0–{ushort.MaxValue}).");
                    ms.WriteTagLengthValue((ushort)entry.Tag, value);
                }
                else
                {
                    ms.WriteLengthValue(value);
                }
            }

            BuildOutputText = InputEncodingHelper.Encode(ms.ToArray(), TextEncodingFormat.Hex);
            _ = ShowSuccessAsync("Container built.");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    // --- Inspect ---

    public string? InspectInputText
    {
        get;
        set
        {
            if (SetProperty(ref field, value))
                InspectHasError = false;
        }
    }

    public bool InspectHasError { get; set => SetProperty(ref field, value); }

    public ObservableCollection<ParsedEntryViewModel> ParsedEntries { get; } = [];

    private void Inspect()
    {
        ParsedEntries.Clear();

        byte[] bytes;
        try
        {
            bytes = InputEncodingHelper.Decode(InspectInputText, TextEncodingFormat.Hex);
        }
        catch
        {
            InspectHasError = true;
            _ = ShowWarningAsync("Enter a valid Hex container.", "Invalid input");
            return;
        }

        var tlv = ShowTag;
        try
        {
            using var ms = new MemoryStream(bytes);
            var index = 0;
            while (ms.Position < ms.Length)
            {
                ushort? tag = null;
                byte[] value;
                if (tlv)
                    (tag, value) = ms.ReadTagLengthValue();
                else
                    value = ms.ReadLengthValue();

                ParsedEntries.Add(new ParsedEntryViewModel
                {
                    Index = index++,
                    Tag = tag is { } t ? t.ToString(CultureInfo.InvariantCulture) : "-",
                    Length = value.Length,
                    ValueHex = InputEncodingHelper.Encode(value, TextEncodingFormat.Hex),
                    ValuePreview = SafeUtf8Preview(value)
                });
            }

            _ = ShowSuccessAsync($"Parsed {ParsedEntries.Count} entr{(ParsedEntries.Count == 1 ? "y" : "ies")}.");
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(
                ParsedEntries.Count == 0
                    ? ex.Message
                    : $"Stopped after {ParsedEntries.Count} entr{(ParsedEntries.Count == 1 ? "y" : "ies")}: {ex.Message}",
                "Malformed container");
        }
    }

    // --- Typed value round-trip ---

    // Display order maps directly to the write/read switch (0=Int16, 1=Int32, 2=Int64, 3=Bool, 4=Float, 5=Double).
    public string[] TypedTypeOptions { get; } = ["Int16", "Int32", "Int64", "Bool", "Float", "Double"];

    public int SelectedTypedTypeIndex { get; set => SetProperty(ref field, value); } = 1;

    public string? TypedValueText { get; set => SetProperty(ref field, value); }

    public string? TypedHexText { get; set => SetProperty(ref field, value); }

    private void EncodeTyped()
    {
        try
        {
            var inv = CultureInfo.InvariantCulture;
            var text = TypedValueText ?? "";
            using var ms = new MemoryStream();
            switch (SelectedTypedTypeIndex)
            {
                case 0: ms.WriteShort(short.Parse(text, inv)); break;
                case 1: ms.WriteInt(int.Parse(text, inv)); break;
                case 2: ms.WriteLong(long.Parse(text, inv)); break;
                case 3: ms.WriteBool(bool.Parse(text)); break;
                case 4: ms.WriteFloat(float.Parse(text, inv)); break;
                default: ms.WriteDouble(double.Parse(text, inv)); break;
            }

            TypedHexText = InputEncodingHelper.Encode(ms.ToArray(), TextEncodingFormat.Hex);
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            _ = ShowWarningAsync($"'{TypedValueText}' is not a valid {TypedTypeOptions[SelectedTypedTypeIndex]}.",
                "Invalid value");
        }
    }

    private void DecodeTyped()
    {
        byte[] bytes;
        try
        {
            bytes = InputEncodingHelper.Decode(TypedHexText, TextEncodingFormat.Hex);
        }
        catch
        {
            _ = ShowWarningAsync("Enter valid Hex.", "Invalid value");
            return;
        }

        try
        {
            var inv = CultureInfo.InvariantCulture;
            using var ms = new MemoryStream(bytes);
            TypedValueText = SelectedTypedTypeIndex switch
            {
                0 => ms.ReadShort().ToString(inv),
                1 => ms.ReadInt().ToString(inv),
                2 => ms.ReadLong().ToString(inv),
                3 => ms.ReadBool().ToString(),
                4 => ms.ReadFloat().ToString(inv),
                _ => ms.ReadDouble().ToString(inv)
            };
        }
        catch (Exception ex)
        {
            _ = ShowErrorAsync(ex.Message);
        }
    }

    private static string SafeUtf8Preview(byte[] value)
    {
        try
        {
            return value.GetUtf8String();
        }
        catch
        {
            return "";
        }
    }
}

/// <summary>An editable entry in the container builder: an optional tag plus a value in a chosen encoding.</summary>
public class StreamEntryViewModel : ObservableObject
{
    /// <summary>Tag (0–65535); only used under Tag-Length-Value framing.</summary>
    public int Tag { get; set => SetProperty(ref field, value); }

    /// <summary>True when the tag column applies (Tag-Length-Value framing).</summary>
    public bool ShowTag { get; set => SetProperty(ref field, value); }

    public string[] ValueEncodingOptions { get; } = InputEncodingHelper.Labels;

    /// <summary>Encoding used to read the value text. Defaults to UTF-8.</summary>
    public int SelectedValueEncodingIndex { get; set => SetProperty(ref field, value); }

    public string? ValueText { get; set => SetProperty(ref field, value); }

    /// <summary>Removes this entry from its container; wired up by the page when the entry is created.</summary>
    public IRelayCommand? RemoveCommand { get; set => SetProperty(ref field, value); }
}

/// <summary>A read-only parsed entry displayed by the container inspector.</summary>
public class ParsedEntryViewModel
{
    public int Index { get; init; }
    public string Tag { get; init; } = "-";
    public int Length { get; init; }
    public string ValueHex { get; init; } = "";
    public string ValuePreview { get; init; } = "";
}
