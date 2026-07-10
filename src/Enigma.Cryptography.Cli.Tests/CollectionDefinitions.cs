using Xunit;

namespace Enigma.Cryptography.Cli.Tests;

/// <summary>
/// Serializes tests that mutate process-global state such as <see cref="System.Console.Out"/>,
/// preventing them from running concurrently with one another.
/// </summary>
[CollectionDefinition("ConsoleSerial", DisableParallelization = true)]
public sealed class ConsoleSerialCollection;
