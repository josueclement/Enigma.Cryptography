using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using Enigma.Cryptography.Desktop.Models;

namespace Enigma.Cryptography.Desktop;

/// <summary>
/// Locates and seeds the per-user <c>config.json</c>, and persists the theme choice while
/// preserving every other setting.
/// </summary>
public static class ConfigurationSetup
{
    // Per-user config under the platform application-data folder
    // (%APPDATA% on Windows, ~/.config on Linux, ~/Library/Application Support on macOS).
    public static string GetConfigFilePath()
    {
        var configDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "EnigmaCryptography");
        return Path.Combine(configDir, "config.json");
    }

    public static void EnsureConfigFileExists(string path)
    {
        var dir = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(dir))
            Directory.CreateDirectory(dir);

        if (!File.Exists(path))
        {
            File.WriteAllText(path, """
                {
                  "DefaultPaths": {
                    "Keys": "",
                    "Files": "",
                    "Theme": "Dark"
                  }
                }
                """);
        }
    }

    /// <summary>
    /// Persists the chosen theme ("Dark" / "Light") to the config file, preserving all other settings.
    /// </summary>
    public static void SaveTheme(string theme)
    {
        var path = GetConfigFilePath();
        EnsureConfigFileExists(path);

        JsonObject root;
        try
        {
            root = JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? new JsonObject();
        }
        catch (JsonException)
        {
            root = new JsonObject();
        }

        if (root[DefaultPathsOptions.SectionName] is not JsonObject defaultPaths)
        {
            defaultPaths = new JsonObject();
            root[DefaultPathsOptions.SectionName] = defaultPaths;
        }

        defaultPaths["Theme"] = theme;

        File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }
}
