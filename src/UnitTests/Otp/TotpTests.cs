using Enigma.Cryptography.Hmac;
using Enigma.Cryptography.Otp;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using Xunit;

namespace UnitTests.Otp;

public class TotpTests
{
    // RFC 6238 Appendix B uses a distinct ASCII seed per algorithm (20 / 32 / 64 bytes).
    private static byte[] SeedFor(OtpHashAlgorithm algorithm) => algorithm switch
    {
        OtpHashAlgorithm.Sha1 => Encoding.ASCII.GetBytes("12345678901234567890"),
        OtpHashAlgorithm.Sha256 => Encoding.ASCII.GetBytes("12345678901234567890123456789012"),
        OtpHashAlgorithm.Sha512 => Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234"),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    private static ITotpService CreateService(
        OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1,
        int digits = 6,
        int periodSeconds = 30)
        => new TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()))
            .CreateTotpService(SeedFor(algorithm), digits, periodSeconds, algorithm);

    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public void Generate_MatchesRfc6238AppendixB(string algorithm, long time, string expectedCode)
    {
        var algo = Enum.Parse<OtpHashAlgorithm>(algorithm);
        var service = CreateService(algo, digits: 8);
        Assert.Equal(expectedCode, service.Generate(DateTimeOffset.FromUnixTimeSeconds(time)));
    }

    [Fact]
    public void Generate_DefaultTimestamp_UsesCurrentTime()
    {
        var service = CreateService();
        var now = DateTimeOffset.UtcNow;
        // The parameterless overload must agree with an explicit "now" within the same time step.
        Assert.Equal(service.Generate(now), service.Generate());
    }

    [Fact]
    public void Verify_ExactStep_ReturnsTrue()
    {
        var service = CreateService();
        var when = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var code = service.Generate(when);
        Assert.True(service.Verify(code, window: 0, timestamp: when));
    }

    [Fact]
    public void Verify_WrongCode_ReturnsFalse()
    {
        var service = CreateService();
        var when = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var real = service.Generate(when);
        var wrong = real == "000000" ? "111111" : "000000";
        Assert.False(service.Verify(wrong, window: 1, timestamp: when));
    }

    [Fact]
    public void Verify_PreviousStepWithinWindow_MatchesAndReportsStep()
    {
        var service = CreateService();
        var when = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var previousCode = service.Generate(when.AddSeconds(-30));

        var matched = service.Verify(previousCode, window: 1, out var matchedStep, timestamp: when);

        Assert.True(matched);
        Assert.Equal(when.ToUnixTimeSeconds() / 30 - 1, matchedStep);
    }

    [Fact]
    public void Verify_NextStepWithinWindow_MatchesAndReportsStep()
    {
        var service = CreateService();
        var when = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var nextCode = service.Generate(when.AddSeconds(30));

        var matched = service.Verify(nextCode, window: 1, out var matchedStep, timestamp: when);

        Assert.True(matched);
        Assert.Equal(when.ToUnixTimeSeconds() / 30 + 1, matchedStep);
    }

    [Fact]
    public void Verify_OutsideWindow_ReturnsFalse()
    {
        var service = CreateService();
        var when = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        // Code from three steps ago is outside a window of 1.
        var oldCode = service.Generate(when.AddSeconds(-90));

        var matched = service.Verify(oldCode, window: 1, out var matchedStep, timestamp: when);

        Assert.False(matched);
        Assert.Equal(-1, matchedStep);
    }

    [Fact]
    public void Verify_NegativeWindow_Throws()
    {
        var service = CreateService();
        Assert.Throws<ArgumentOutOfRangeException>(() => service.Verify("123456", -1));
    }

    [Fact]
    public void Verify_NullCode_Throws()
    {
        var service = CreateService();
        Assert.Throws<ArgumentNullException>(() => service.Verify(null!));
    }

    [Theory]
    [InlineData(1234567890, 30)] // exact multiple of 30 → full period remains
    [InlineData(1234567895, 25)]
    [InlineData(1234567889, 1)]
    public void GetRemainingSeconds_ReturnsSecondsLeftInStep(long time, int expected)
    {
        var service = CreateService();
        Assert.Equal(expected, service.GetRemainingSeconds(DateTimeOffset.FromUnixTimeSeconds(time)));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(10)]
    public void Create_InvalidDigits_Throws(int digits)
    {
        var factory = new TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()));
        Assert.Throws<ArgumentOutOfRangeException>(() => factory.CreateTotpService(SeedFor(OtpHashAlgorithm.Sha1), digits));
    }

    [Fact]
    public void Create_InvalidPeriod_Throws()
    {
        var factory = new TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => factory.CreateTotpService(SeedFor(OtpHashAlgorithm.Sha1), periodSeconds: 0));
    }

    [Fact]
    public void Create_NullSecret_Throws()
    {
        var factory = new TotpServiceFactory(new HotpServiceFactory(new HmacServiceFactory()));
        Assert.Throws<ArgumentNullException>(() => factory.CreateTotpService(null!));
    }

    [Fact]
    public void Ctor_NullHotpFactory_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new TotpServiceFactory(null!));
    }

    public static IEnumerable<object[]> GetCsvValues()
    {
        return File.ReadAllLines(Path.Combine("Otp", "totp.csv"))
            .Skip(1)
            .Where(line => !string.IsNullOrWhiteSpace(line))
            .Select(line =>
            {
                var values = line.Split(',');
                return new object[]
                {
                    values[0],                                           // algorithm
                    long.Parse(values[1], CultureInfo.InvariantCulture), // time (unix seconds)
                    values[2]                                            // expected code
                };
            });
    }
}
