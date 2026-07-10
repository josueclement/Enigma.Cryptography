using System;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Cli;

/// <summary>
/// Wraps a command's core logic with the CLI's shared "exception → standard error → exit code"
/// policy, so every subcommand reports failures consistently. Diagnostics go to standard error;
/// results (written by the command body) go to standard output.
/// </summary>
public static class CommandExecution
{
    /// <summary>
    /// Runs <paramref name="action"/>, translating exceptions into the matching
    /// <see cref="ExitCodes"/> value and a one-line stderr message.
    /// </summary>
    /// <param name="action">The command body; receives the cancellation token.</param>
    /// <param name="cancellationToken">Token cancelled on Ctrl-C by the invocation pipeline.</param>
    /// <returns>The exit code to return from the command.</returns>
    public static async Task<int> RunAsync(Func<CancellationToken, Task> action, CancellationToken cancellationToken)
    {
        try
        {
            await action(cancellationToken);
            return ExitCodes.Success;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Operation cancelled.");
            return ExitCodes.Cancelled;
        }
        catch (InvalidCipherTextException ex)
        {
            // Wrong key, tampered ciphertext, failed GCM tag, and similar data-driven crypto failures.
            Console.Error.WriteLine($"Cryptographic failure: {ex.Message}");
            return ExitCodes.CryptographicFailure;
        }
        catch (UsageException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.Error;
        }
        catch (Exception ex)
        {
            // Top-level catch-all: usage, I/O, and any other error report cleanly (no stack trace)
            // and map to the documented exit code rather than crashing with an undefined one.
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.Error;
        }
    }
}
