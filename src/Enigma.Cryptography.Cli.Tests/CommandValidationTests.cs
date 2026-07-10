using Enigma.Cryptography.Cli;
using Xunit;

namespace Enigma.Cryptography.Cli.Tests;

public class CommandValidationTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Required_NullOrEmpty_Throws(string? value)
    {
        var ex = Assert.Throws<UsageException>(() => CommandValidation.Required(value, "key"));
        Assert.Equal("Option 'key' is required.", ex.Message);
    }

    [Fact]
    public void Required_NonEmpty_DoesNotThrow()
    {
        Assert.Null(Record.Exception(() => CommandValidation.Required("value", "key")));
    }

    [Fact]
    public void RequiredWhen_ConditionTrueAndEmpty_Throws()
    {
        var ex = Assert.Throws<UsageException>(
            () => CommandValidation.RequiredWhen(true, null, "nonce", "for GCM mode"));
        Assert.Equal("Option 'nonce' is required for GCM mode.", ex.Message);
    }

    [Fact]
    public void RequiredWhen_ConditionFalse_DoesNotThrow()
    {
        Assert.Null(Record.Exception(
            () => CommandValidation.RequiredWhen(false, null, "nonce", "for GCM mode")));
    }

    [Fact]
    public void RequiredWhen_ConditionTrueButValuePresent_DoesNotThrow()
    {
        Assert.Null(Record.Exception(
            () => CommandValidation.RequiredWhen(true, "abc123", "nonce", "for GCM mode")));
    }

    [Fact]
    public void MutuallyExclusive_NoneSet_DoesNotThrow()
    {
        Assert.Null(Record.Exception(
            () => CommandValidation.MutuallyExclusive(("--text", false), ("--value", false))));
    }

    [Fact]
    public void MutuallyExclusive_OneSet_DoesNotThrow()
    {
        Assert.Null(Record.Exception(
            () => CommandValidation.MutuallyExclusive(("--text", true), ("--value", false))));
    }

    [Fact]
    public void MutuallyExclusive_TwoSet_Throws()
    {
        var ex = Assert.Throws<UsageException>(
            () => CommandValidation.MutuallyExclusive(("--text", true), ("--value", true)));
        Assert.Contains("--text", ex.Message);
        Assert.Contains("--value", ex.Message);
    }

    [Fact]
    public void MutuallyExclusive_ThreeSet_Throws()
    {
        var ex = Assert.Throws<UsageException>(
            () => CommandValidation.MutuallyExclusive(("--a", true), ("--b", true), ("--c", true)));
        Assert.Contains("--a", ex.Message);
        Assert.Contains("--b", ex.Message);
        Assert.Contains("--c", ex.Message);
    }
}
