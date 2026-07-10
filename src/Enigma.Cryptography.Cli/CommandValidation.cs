using System;
using System.Collections.Generic;

namespace Enigma.Cryptography.Cli;

/// <summary>
/// Signals a usage or validation error — a bad or missing option combination, an unreadable
/// file, malformed input, and the like. <see cref="CommandExecution"/> maps this to
/// <see cref="ExitCodes.Error"/> and prints the message to standard error.
/// </summary>
public sealed class UsageException : Exception
{
    /// <summary>Initializes the exception with a user-facing message.</summary>
    /// <param name="message">The message shown on standard error.</param>
    public UsageException(string message) : base(message)
    {
    }
}

/// <summary>
/// Helpers for cross-option requirements that <c>System.CommandLine</c> cannot express
/// declaratively (for example, "option B is required when option A has a particular value").
/// Each helper throws <see cref="UsageException"/> when its rule is violated, so callers can
/// validate inline at the top of a command action.
/// </summary>
public static class CommandValidation
{
    /// <summary>Throws when <paramref name="value"/> is null or empty for the named option.</summary>
    /// <param name="value">The option value to check.</param>
    /// <param name="optionName">The option name to name in the error message.</param>
    public static void Required(string? value, string optionName)
    {
        if (string.IsNullOrEmpty(value))
            throw new UsageException($"Option '{optionName}' is required.");
    }

    /// <summary>
    /// Throws when <paramref name="condition"/> holds but the dependent option value is missing.
    /// </summary>
    /// <param name="condition">The trigger condition (typically another option's state).</param>
    /// <param name="dependentValue">The value of the option required by the condition.</param>
    /// <param name="dependentOption">The dependent option's name for the error message.</param>
    /// <param name="because">A short clause explaining why it is required (e.g. "for GCM mode").</param>
    public static void RequiredWhen(bool condition, string? dependentValue, string dependentOption, string because)
    {
        if (condition && string.IsNullOrEmpty(dependentValue))
            throw new UsageException($"Option '{dependentOption}' is required {because}.");
    }

    /// <summary>Throws when more than one of the given mutually-exclusive options is set.</summary>
    /// <param name="options">The candidate options with a flag indicating whether each was set.</param>
    public static void MutuallyExclusive(params (string Name, bool IsSet)[] options)
    {
        List<string> set = new();
        foreach ((string name, bool isSet) in options)
        {
            if (isSet)
                set.Add(name);
        }

        if (set.Count > 1)
            throw new UsageException($"Options {string.Join(", ", set)} cannot be used together.");
    }
}
