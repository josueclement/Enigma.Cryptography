using Enigma.Cryptography.Otp;
using System;
using System.Text;
using Xunit;

namespace UnitTests.Otp;

public class OtpProvisioningTests
{
    // ASCII "12345678901234567890" (20 bytes) → unpadded Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("12345678901234567890");
    private const string SecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Fact]
    public void BuildUri_KnownVector_ProducesExpectedString()
    {
        var uri = OtpProvisioning.BuildUri("Example", "alice", Secret);

        Assert.Equal(
            $"otpauth://totp/Example:alice?secret={SecretBase32}&issuer=Example&algorithm=SHA1&digits=6&period=30",
            uri);
    }

    [Fact]
    public void BuildUri_EscapesSpecialCharactersInLabel()
    {
        var uri = OtpProvisioning.BuildUri("ACME Co", "alice@acme.com", Secret);

        Assert.StartsWith("otpauth://totp/ACME%20Co:alice%40acme.com?", uri);
        Assert.Contains("&issuer=ACME%20Co", uri);
    }

    [Fact]
    public void BuildUri_NoIssuer_OmitsPrefixAndParameter()
    {
        var uri = OtpProvisioning.BuildUri(issuer: "", "alice", Secret);

        Assert.Equal(
            $"otpauth://totp/alice?secret={SecretBase32}&algorithm=SHA1&digits=6&period=30",
            uri);
    }

    [Fact]
    public void BuildThenParse_RoundTrips()
    {
        var uri = OtpProvisioning.BuildUri(
            "ACME Co", "alice@acme.com", Secret,
            digits: 8, periodSeconds: 60, algorithm: OtpHashAlgorithm.Sha256);

        var parsed = OtpProvisioning.ParseUri(uri);

        Assert.Equal("ACME Co", parsed.Issuer);
        Assert.Equal("alice@acme.com", parsed.AccountName);
        Assert.Equal(Secret, parsed.Secret);
        Assert.Equal(8, parsed.Digits);
        Assert.Equal(60, parsed.PeriodSeconds);
        Assert.Equal(OtpHashAlgorithm.Sha256, parsed.Algorithm);
    }

    [Fact]
    public void ParseUri_MinimalUri_AppliesDefaults()
    {
        var parsed = OtpProvisioning.ParseUri($"otpauth://totp/alice?secret={SecretBase32}");

        Assert.Null(parsed.Issuer);
        Assert.Equal("alice", parsed.AccountName);
        Assert.Equal(Secret, parsed.Secret);
        Assert.Equal(6, parsed.Digits);
        Assert.Equal(30, parsed.PeriodSeconds);
        Assert.Equal(OtpHashAlgorithm.Sha1, parsed.Algorithm);
    }

    [Fact]
    public void ParseUri_IssuerQueryParam_TakesPrecedenceOverLabel()
    {
        var parsed = OtpProvisioning.ParseUri(
            $"otpauth://totp/LabelIssuer:alice?secret={SecretBase32}&issuer=ParamIssuer");

        Assert.Equal("ParamIssuer", parsed.Issuer);
        Assert.Equal("alice", parsed.AccountName);
    }

    [Fact]
    public void ParseUri_IssuerFromLabelWhenNoParam()
    {
        var parsed = OtpProvisioning.ParseUri($"otpauth://totp/LabelIssuer:alice?secret={SecretBase32}");

        Assert.Equal("LabelIssuer", parsed.Issuer);
        Assert.Equal("alice", parsed.AccountName);
    }

    [Theory]
    [InlineData("https://totp/alice?secret=ABCD")]              // wrong scheme
    [InlineData("otpauth://hotp/alice?secret=ABCD")]            // unsupported type
    [InlineData("otpauth://totp/alice")]                        // no secret
    [InlineData("otpauth://totp/alice?secret=")]                // empty secret
    public void ParseUri_Invalid_Throws(string uri)
    {
        Assert.Throws<FormatException>(() => OtpProvisioning.ParseUri(uri));
    }

    [Fact]
    public void ParseUri_NonNumericDigits_Throws()
    {
        Assert.Throws<FormatException>(
            () => OtpProvisioning.ParseUri($"otpauth://totp/alice?secret={SecretBase32}&digits=abc"));
    }

    [Fact]
    public void ParseUri_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => OtpProvisioning.ParseUri(null!));
    }

    [Fact]
    public void GenerateSecret_DefaultSize_Is20Bytes()
    {
        Assert.Equal(20, OtpProvisioning.GenerateSecret().Length);
    }

    [Fact]
    public void GenerateSecret_CustomSize_Honored()
    {
        Assert.Equal(32, OtpProvisioning.GenerateSecret(32).Length);
    }

    [Fact]
    public void GenerateSecret_BelowMinimum_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => OtpProvisioning.GenerateSecret(15));
    }

    [Fact]
    public void BuildUri_NullSecret_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => OtpProvisioning.BuildUri("Example", "alice", null!));
    }

    [Fact]
    public void BuildUri_BlankAccountName_Throws()
    {
        Assert.Throws<ArgumentException>(() => OtpProvisioning.BuildUri("Example", "  ", Secret));
    }
}
