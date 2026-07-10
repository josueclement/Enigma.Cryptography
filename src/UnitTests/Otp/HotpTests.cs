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

public class HotpTests
{
    // RFC 4226 Appendix D shared secret: ASCII "12345678901234567890" (20 bytes).
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("12345678901234567890");

    private static IHotpService CreateService(int digits = 6, OtpHashAlgorithm algorithm = OtpHashAlgorithm.Sha1)
        => new HotpServiceFactory(new HmacServiceFactory()).CreateHotpService(Secret, digits, algorithm);

    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public void Generate_MatchesRfc4226AppendixD(long counter, string expectedCode)
    {
        var service = CreateService();
        Assert.Equal(expectedCode, service.Generate(counter));
    }

    [Fact]
    public void Generate_HonorsDigitParameter()
    {
        // RFC 4226 Appendix D: counter 0 truncates to decimal 1284755224 → 8-digit HOTP 84755224.
        var service = CreateService(digits: 8);
        Assert.Equal("84755224", service.Generate(0));
    }

    [Fact]
    public void Verify_ExactCounter_ReturnsTrue()
    {
        var service = CreateService();
        Assert.True(service.Verify("755224", 0));
    }

    [Fact]
    public void Verify_WrongCode_ReturnsFalse()
    {
        var service = CreateService();
        Assert.False(service.Verify("000000", 0));
    }

    [Fact]
    public void Verify_DefaultWindow_DoesNotMatchAdjacentCounter()
    {
        var service = CreateService();
        // "287082" is the code for counter 1; it must not match counter 0 with the default window (0).
        Assert.False(service.Verify("287082", 0));
    }

    [Fact]
    public void Verify_ForwardWindow_FindsDriftedCounter()
    {
        var service = CreateService();
        // Code for counter 3, verified starting at counter 0 with a window of 3.
        var matched = service.Verify("969429", 0, window: 3, out var matchedCounter);
        Assert.True(matched);
        Assert.Equal(3, matchedCounter);
    }

    [Fact]
    public void Verify_OutsideWindow_ReturnsFalse()
    {
        var service = CreateService();
        // Code for counter 5 is outside a window of 3 starting at counter 0.
        var matched = service.Verify("254676", 0, window: 3, out var matchedCounter);
        Assert.False(matched);
        Assert.Equal(-1, matchedCounter);
    }

    [Fact]
    public void Verify_NegativeWindow_Throws()
    {
        var service = CreateService();
        Assert.Throws<ArgumentOutOfRangeException>(() => service.Verify("755224", 0, -1));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(10)]
    public void Create_InvalidDigits_Throws(int digits)
    {
        var factory = new HotpServiceFactory(new HmacServiceFactory());
        Assert.Throws<ArgumentOutOfRangeException>(() => factory.CreateHotpService(Secret, digits));
    }

    [Fact]
    public void Create_NullSecret_Throws()
    {
        var factory = new HotpServiceFactory(new HmacServiceFactory());
        Assert.Throws<ArgumentNullException>(() => factory.CreateHotpService(null!));
    }

    [Fact]
    public void Ctor_NullHmacFactory_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new HotpServiceFactory(null!));
    }

    public static IEnumerable<object[]> GetCsvValues()
    {
        return File.ReadAllLines(Path.Combine("Otp", "hotp.csv"))
            .Skip(1)
            .Where(line => !string.IsNullOrWhiteSpace(line))
            .Select(line =>
            {
                var values = line.Split(',');
                return new object[]
                {
                    long.Parse(values[0], CultureInfo.InvariantCulture), // counter
                    values[1]                                            // expected code
                };
            });
    }
}
