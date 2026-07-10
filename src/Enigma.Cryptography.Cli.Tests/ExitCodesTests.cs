using Enigma.Cryptography.Cli;
using Xunit;

namespace Enigma.Cryptography.Cli.Tests;

public class ExitCodesTests
{
    [Fact]
    public void Success_IsZero()
    {
        Assert.Equal(0, ExitCodes.Success);
    }

    [Fact]
    public void CryptographicFailure_IsOne()
    {
        Assert.Equal(1, ExitCodes.CryptographicFailure);
    }

    [Fact]
    public void Error_IsTwo()
    {
        Assert.Equal(2, ExitCodes.Error);
    }

    [Fact]
    public void Cancelled_Is130()
    {
        Assert.Equal(130, ExitCodes.Cancelled);
    }
}
