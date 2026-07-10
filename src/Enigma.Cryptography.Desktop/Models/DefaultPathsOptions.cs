namespace Enigma.Cryptography.Desktop.Models;

/// <summary>
/// Per-user preferences bound from <c>config.json</c> via the options pattern:
/// default browse directories plus the persisted UI theme.
/// </summary>
public class DefaultPathsOptions
{
    public const string SectionName = "DefaultPaths";

    /// <summary>Default directory for key / certificate (.pem, .der, .pfx) browse dialogs.</summary>
    public string Keys { get; set; } = "";

    /// <summary>Default directory for data file (encrypt / decrypt / hash) browse dialogs.</summary>
    public string Files { get; set; } = "";

    /// <summary>The persisted UI theme ("Dark" or "Light"). Defaults to Dark.</summary>
    public string Theme { get; set; } = "Dark";
}
