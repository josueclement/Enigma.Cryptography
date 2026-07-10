using System.CommandLine;
using Enigma.Cryptography.Cli.Commands;

namespace Enigma.Cryptography.Cli;

/// <summary>
/// Builds the <c>enigma-crypto</c> command tree. Each library module contributes one
/// subcommand group; this scaffolding phase wires the root command plus a <c>rand</c> smoke
/// command that exercises the shared output pipeline. Later phases add the remaining groups,
/// reusing the shared I/O and validation helpers established here.
/// </summary>
public static class CliApplication
{
    private const string RootDescription =
        "enigma-crypto — command-line interface to the Enigma.Cryptography library.";

    /// <summary>
    /// Builds the fully-populated root command, ready to parse and invoke.
    /// </summary>
    /// <returns>The configured <see cref="RootCommand"/>.</returns>
    public static RootCommand BuildRootCommand()
    {
        RootCommand root = new(RootDescription);
        root.Subcommands.Add(RandCommand.Create());
        return root;
    }
}
