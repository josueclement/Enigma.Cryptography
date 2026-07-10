using System.CommandLine;
using Enigma.Cryptography.Cli.Commands;

namespace Enigma.Cryptography.Cli;

/// <summary>
/// Builds the <c>enigma-crypto</c> command tree. Each library module contributes one
/// subcommand group; the scaffolding phase wired the root command plus a <c>rand</c> smoke
/// command, the symmetric-cipher phase adds the <c>block</c> and <c>stream</c> groups, the
/// hashing phase adds the <c>hash</c> and <c>hmac</c> commands, the KDF phase adds the
/// <c>kdf</c> group, the encoding &amp; utilities phase adds the <c>encode</c>/<c>decode</c>,
/// <c>pad</c>/<c>unpad</c>, and <c>container</c> commands, the OTP phase adds the
/// <c>hotp</c>, <c>totp</c>, and <c>otp</c> groups, the RSA phase adds the <c>rsa</c> group, the
/// PQC phase adds the <c>mldsa</c> and <c>mlkem</c> groups, and the X.509 phase adds the <c>cert</c>
/// group — completing the command tree.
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
        root.Subcommands.Add(BlockCipherCommand.Create());
        root.Subcommands.Add(StreamCipherCommand.Create());
        root.Subcommands.Add(HashCommand.Create());
        root.Subcommands.Add(HmacCommand.Create());
        root.Subcommands.Add(KdfCommand.Create());
        root.Subcommands.Add(EncodeCommand.Create());
        root.Subcommands.Add(DecodeCommand.Create());
        root.Subcommands.Add(PadCommand.CreatePad());
        root.Subcommands.Add(PadCommand.CreateUnpad());
        root.Subcommands.Add(ContainerCommand.Create());
        root.Subcommands.Add(RandCommand.Create());
        root.Subcommands.Add(HotpCommand.Create());
        root.Subcommands.Add(TotpCommand.Create());
        root.Subcommands.Add(OtpCommand.Create());
        root.Subcommands.Add(RsaCommand.Create());
        root.Subcommands.Add(MlDsaCommand.Create());
        root.Subcommands.Add(MlKemCommand.Create());
        root.Subcommands.Add(CertCommand.Create());
        return root;
    }
}
