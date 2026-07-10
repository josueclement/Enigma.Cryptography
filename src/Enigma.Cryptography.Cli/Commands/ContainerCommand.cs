using System;
using System.CommandLine;
using System.Globalization;
using System.IO;
using System.Text;
using Enigma.Cryptography.Cli.Io;
using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.Extensions;

namespace Enigma.Cryptography.Cli.Commands;

/// <summary>
/// The developer-oriented <c>container</c> command group: builds and inspects the library's
/// length-value (LV) and tag-length-value (TLV) byte containers
/// (<see cref="StreamExtensionsLengthValue"/> / <see cref="StreamExtensionsTagLengthValue"/>),
/// mirroring the Desktop app's Stream Tools page. <c>build</c> frames a sequence of entries into a
/// blob (raw to <c>--out</c>, encoded text on stdout); <c>inspect</c> walks a blob and prints each
/// entry's length (and tag, for TLV), hex, and a safe UTF-8 preview.
/// </summary>
public static class ContainerCommand
{
    private static readonly string[] Framings = ["lv", "tlv"];

    /// <summary>Builds the <c>container</c> command with its <c>build</c> and <c>inspect</c> subcommands.</summary>
    /// <returns>The configured command.</returns>
    public static Command Create()
    {
        Command container = new(
            "container",
            "Build and inspect length-value / tag-length-value byte containers.");
        container.Subcommands.Add(CreateBuild());
        container.Subcommands.Add(CreateInspect());
        return container;
    }

    private static Command CreateBuild()
    {
        Option<string> framingOption = new("--framing", "-f")
        {
            Description = "Framing: lv (length-value) or tlv (tag-length-value). Default lv.",
            DefaultValueFactory = _ => "lv"
        };
        framingOption.AcceptOnlyFromAmong(Framings);

        Option<string> valueEncodingOption = new("--value-encoding")
        {
            Description = "Encoding of each --entry value: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        valueEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Option<string[]> entryOption = new("--entry")
        {
            Description = "A container entry (repeatable). LV: an encoded value. TLV: '<tag>:<value>' with tag 0-65535.",
            Required = true,
            Arity = ArgumentArity.OneOrMore
        };

        Option<string?> outOption = new("--out", "-o")
        {
            Description = "Write the raw container bytes to this file instead of encoded text on stdout."
        };

        Option<string> encodingOption = new("--encoding", "-e")
        {
            Description = "Output encoding for stdout: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        encodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Command command = new("build", "Build a length-value / tag-length-value container from entries.")
        {
            framingOption,
            valueEncodingOption,
            entryOption,
            outOption,
            encodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                bool tlv = parseResult.GetValue(framingOption) == "tlv";
                OutputEncodingType valueEncoding = OutputEncodingParser.Parse(parseResult.GetValue(valueEncodingOption)!);
                string[] entries = parseResult.GetValue(entryOption) ?? [];
                string? outPath = parseResult.GetValue(outOption);
                OutputEncodingType outEncoding = OutputEncodingParser.Parse(parseResult.GetValue(encodingOption)!);

                if (entries.Length == 0)
                    throw new UsageException("At least one --entry is required.");

                IEncodingService codec = OutputEncodingParser.CreateService(valueEncoding);

                using MemoryStream ms = new();
                foreach (string entry in entries)
                {
                    if (tlv)
                    {
                        (ushort tag, string encodedValue) = ParseTlvEntry(entry);
                        ms.WriteTagLengthValue(tag, DecodeValue(codec, encodedValue));
                    }
                    else
                    {
                        ms.WriteLengthValue(DecodeValue(codec, entry));
                    }
                }

                await OutputWriter.WriteAsync(ms.ToArray(), outPath, outEncoding, ct);
            }, cancellationToken));

        return command;
    }

    private static Command CreateInspect()
    {
        Option<string> framingOption = new("--framing", "-f")
        {
            Description = "Framing: lv (length-value) or tlv (tag-length-value). Default lv.",
            DefaultValueFactory = _ => "lv"
        };
        framingOption.AcceptOnlyFromAmong(Framings);

        Option<string?> inOption = new("--in", "-i")
        {
            Description = "Read the raw container bytes from this file. Takes precedence over --value and stdin."
        };

        Option<string?> valueOption = new("--value")
        {
            Description = "Inline container bytes as an encoded value, decoded with --in-encoding."
        };

        Option<string> inEncodingOption = new("--in-encoding")
        {
            Description = "Encoding of --value: hex, base64, or base32 (default hex).",
            DefaultValueFactory = _ => "hex"
        };
        inEncodingOption.AcceptOnlyFromAmong(OutputEncodingParser.Tokens);

        Command command = new("inspect", "Parse a container and print each entry (index, tag, length, hex, preview).")
        {
            framingOption,
            inOption,
            valueOption,
            inEncodingOption
        };

        command.SetAction((parseResult, cancellationToken) =>
            CommandExecution.RunAsync(async ct =>
            {
                bool tlv = parseResult.GetValue(framingOption) == "tlv";
                string? inPath = parseResult.GetValue(inOption);
                string? value = parseResult.GetValue(valueOption);
                OutputEncodingType inEncoding = OutputEncodingParser.Parse(parseResult.GetValue(inEncodingOption)!);

                byte[]? inline = value is not null ? InputResolver.FromEncoded(value, inEncoding) : null;
                byte[] container = await InputResolver.ResolveAsync(inPath, inline, ct);

                IEncodingService hex = OutputEncodingParser.CreateService(OutputEncodingType.Hex);

                using MemoryStream ms = new(container, writable: false);
                int index = 0;
                try
                {
                    while (ms.Position < ms.Length)
                    {
                        ushort? tag = null;
                        byte[] entryValue;
                        if (tlv)
                        {
                            (ushort t, byte[] v) = ms.ReadTagLengthValue();
                            tag = t;
                            entryValue = v;
                        }
                        else
                        {
                            entryValue = ms.ReadLengthValue();
                        }

                        string line = tlv
                            ? string.Format(CultureInfo.InvariantCulture,
                                "#{0}  tag={1}  len={2}  hex={3}  utf8=\"{4}\"",
                                index, tag, entryValue.Length, hex.Encode(entryValue), SafeUtf8Preview(entryValue))
                            : string.Format(CultureInfo.InvariantCulture,
                                "#{0}  len={1}  hex={2}  utf8=\"{3}\"",
                                index, entryValue.Length, hex.Encode(entryValue), SafeUtf8Preview(entryValue));
                        Console.Out.WriteLine(line);
                        index++;
                    }
                }
                catch (Exception ex) when (ex is IOException or InvalidOperationException)
                {
                    // Truncated or out-of-range length: the entries parsed so far are already printed.
                    throw new UsageException(index == 0
                        ? $"Malformed container: {ex.Message}"
                        : $"Stopped after {index} {Plural(index)}: {ex.Message}");
                }

                Console.Error.WriteLine($"Parsed {index} {Plural(index)}.");
            }, cancellationToken));

        return command;
    }

    // Empty entries are allowed (a zero-length value); the encoding services reject an empty string.
    private static byte[] DecodeValue(IEncodingService codec, string encoded) =>
        encoded.Length == 0 ? [] : codec.Decode(encoded);

    private static (ushort tag, string value) ParseTlvEntry(string entry)
    {
        int colon = entry.IndexOf(':');
        if (colon < 0)
            throw new UsageException($"TLV entry '{entry}' must be in the form '<tag>:<value>'.");

        string tagText = entry[..colon];
        if (!ushort.TryParse(tagText, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort tag))
            throw new UsageException($"TLV entry tag '{tagText}' must be an integer 0-65535.");

        return (tag, entry[(colon + 1)..]);
    }

    // UTF-8 decode with control characters replaced by '.', so the preview never disturbs the terminal.
    private static string SafeUtf8Preview(byte[] value)
    {
        string text = Encoding.UTF8.GetString(value);
        StringBuilder sb = new(text.Length);
        foreach (char c in text)
            sb.Append(char.IsControl(c) ? '.' : c);
        return sb.ToString();
    }

    private static string Plural(int count) => count == 1 ? "entry" : "entries";
}
