using System;
using Enigma.Cryptography;
using Org.BouncyCastle.Security;
using Xunit;

namespace UnitTests;

public class SignatureAlgorithmsTests
{
    [Theory]
    [InlineData(SignatureAlgorithms.Sha1WithRsa)]
    [InlineData(SignatureAlgorithms.Sha256WithRsa)]
    [InlineData(SignatureAlgorithms.Sha384WithRsa)]
    [InlineData(SignatureAlgorithms.Sha512WithRsa)]
    public void SignatureAlgorithms_KnownConstant_ResolvesViaBouncyCastle(string algorithm)
    {
        // GetSigner throws for unrecognized names, so this guards against a typo in the canonical strings.
        var signer = SignerUtilities.GetSigner(algorithm);
        Assert.NotNull(signer);
    }

    [Theory]
    [InlineData(SignatureAlgorithms.Sha1WithRsa)]
    [InlineData(SignatureAlgorithms.Sha256WithRsa)]
    [InlineData(SignatureAlgorithms.Sha384WithRsa)]
    [InlineData(SignatureAlgorithms.Sha512WithRsa)]
    public void SignatureAlgorithms_KnownConstant_UsesCanonicalLowercaseWith(string algorithm)
    {
        Assert.EndsWith("withRSA", algorithm, StringComparison.Ordinal);
    }
}
