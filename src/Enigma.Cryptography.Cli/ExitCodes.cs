namespace Enigma.Cryptography.Cli;

/// <summary>
/// Process exit codes returned by the <c>enigma-crypto</c> CLI. Kept small and stable so
/// scripts can branch on them; every subcommand routes failures through
/// <see cref="CommandExecution"/> to one of these values.
/// </summary>
public static class ExitCodes
{
    /// <summary>The command completed successfully.</summary>
    public const int Success = 0;

    /// <summary>
    /// A cryptographic operation failed for a data/credential reason — wrong key, tampered
    /// ciphertext, a failed authentication tag, or a verification that returned false.
    /// </summary>
    public const int CryptographicFailure = 1;

    /// <summary>A usage, I/O, or otherwise unexpected error (bad options, unreadable file, …).</summary>
    public const int Error = 2;

    /// <summary>The operation was cancelled (Ctrl-C); mirrors the conventional 128 + SIGINT.</summary>
    public const int Cancelled = 130;
}
