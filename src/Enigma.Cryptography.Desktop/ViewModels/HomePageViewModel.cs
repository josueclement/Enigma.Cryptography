using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using Enigma.Cryptography.Extensions;

namespace Enigma.Cryptography.Desktop.ViewModels;

/// <summary>
/// Landing / About page. Describes the application and reports the version of the
/// <c>Enigma.Cryptography</c> library it is built against.
/// </summary>
public class HomePageViewModel : ObservableObject
{
    public string AppTitle => "Enigma.Cryptography";

    public string Subtitle => "A desktop toolkit for the Enigma.Cryptography library.";

    public string Description =>
        "Every library module is surfaced as its own page — symmetric and stream ciphers, hashing " +
        "and HMAC, key derivation, encoding and utilities, one-time passwords, RSA, post-quantum " +
        "algorithms, and X.509 certificates. Pick a module from the navigation rail to get started.";

    /// <summary>The version of the referenced Enigma.Cryptography assembly (e.g. "4.4.0").</summary>
    public string LibraryVersion { get; }

    /// <summary>Module groups that will appear in the navigation as later phases land.</summary>
    public string[] Modules { get; } =
    [
        "Symmetric ciphers (block + stream)",
        "Hashing & HMAC",
        "Key derivation (PBKDF2, Argon2)",
        "Encoding & utilities",
        "One-time passwords (HOTP, TOTP)",
        "RSA & key management",
        "Post-quantum (ML-DSA, ML-KEM)",
        "X.509 certificates"
    ];

    public HomePageViewModel()
    {
        // Read the version off a library type so the About page always reflects the referenced build.
        var version = typeof(EncodingExtensions).Assembly.GetName().Version;
        LibraryVersion = version is null
            ? "unknown"
            : $"{version.Major}.{version.Minor}.{version.Build}";
    }
}
