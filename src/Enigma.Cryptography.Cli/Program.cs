using System.CommandLine;
using System.Threading.Tasks;

namespace Enigma.Cryptography.Cli;

/// <summary>
/// Entry point for the <c>enigma-crypto</c> command-line tool. Builds the root command,
/// parses the process arguments, and invokes the matched subcommand.
/// </summary>
public static class Program
{
    /// <summary>
    /// Parses <paramref name="args"/> and invokes the selected command.
    /// </summary>
    /// <param name="args">Raw process arguments.</param>
    /// <returns>The process exit code (see <see cref="ExitCodes"/>).</returns>
    public static async Task<int> Main(string[] args)
    {
        RootCommand root = CliApplication.BuildRootCommand();
        ParseResult parseResult = root.Parse(args);
        int exitCode = await parseResult.InvokeAsync();

        // System.CommandLine returns 1 on parse failures (missing/invalid options, unknown
        // command). The CLI reserves 1 for cryptographic failure and uses 2 for usage errors, so
        // remap parse failures to keep the ExitCodes contract consistent. When there are no parse
        // errors, the code is whatever the command action returned (0 / 1 / 2 / 130) and is kept.
        return parseResult.Errors.Count > 0 ? ExitCodes.Error : exitCode;
    }
}
