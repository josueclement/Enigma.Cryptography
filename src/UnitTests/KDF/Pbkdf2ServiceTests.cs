using Enigma.Cryptography.DataEncoding;
using Enigma.Cryptography.KDF;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Xunit;

namespace UnitTests.KDF;

public class Pbkdf2ServiceTests
{
    [Theory]
    [MemberData(nameof(GetCsvValues))]
    public void CsvTest(string password, byte[] salt, byte[] expectedKey)
    {
        var srvc = new Pbkdf2Service();
        var key = srvc.GenerateKey(32, password, salt, 50_000);
        Assert.Equal(expectedKey, key);
    }
    
    public static IEnumerable<object[]> GetCsvValues()
    {
        var hex = new HexService();

        return File.ReadAllLines(Path.Combine("KDF", "pbkdf2.csv"))
            .Skip(1)
            .Select(line =>
            {
                var values = line.Split(',');
                return new object[]
                {
                    values[0], // password
                    hex.Decode(values[1]), // salt
                    hex.Decode(values[2]) // expected key
                };
            });
    }

    // Canonical PBKDF2-HMAC-SHA256 test vectors (password="password", salt="salt", dkLen=32).
    [Theory]
    [InlineData("password", "salt", 1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")]
    [InlineData("password", "salt", 2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")]
    [InlineData("password", "salt", 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")]
    public void GenerateKey_HmacSha256_MatchesKnownVectors(string password, string salt, int iterations, string expectedHex)
    {
        var hex = new HexService();
        var key = new Pbkdf2Service().GenerateKey(32, password, Encoding.UTF8.GetBytes(salt), iterations, Pbkdf2Prf.HmacSha256);
        Assert.Equal(hex.Decode(expectedHex), key);
    }

    // The default PRF must remain HMAC-SHA1 (backward compatibility — pins the additive default).
    [Fact]
    public void GenerateKey_DefaultPrf_EqualsExplicitHmacSha1()
    {
        var salt = Encoding.UTF8.GetBytes("salt");
        var withDefault = new Pbkdf2Service().GenerateKey(32, "password", salt, 10_000);
        var withSha1 = new Pbkdf2Service().GenerateKey(32, "password", salt, 10_000, Pbkdf2Prf.HmacSha1);
        Assert.Equal(withSha1, withDefault);
    }

    // Each PRF is wired to a distinct digest, so the same inputs yield four distinct keys.
    [Fact]
    public void GenerateKey_DifferentPrfs_ProduceDifferentKeys()
    {
        var salt = Encoding.UTF8.GetBytes("salt");
        var prfs = new[] { Pbkdf2Prf.HmacSha1, Pbkdf2Prf.HmacSha256, Pbkdf2Prf.HmacSha384, Pbkdf2Prf.HmacSha512 };

        var keys = prfs
            .Select(prf => Convert.ToHexString(new Pbkdf2Service().GenerateKey(32, "password", salt, 1_000, prf)))
            .ToList();

        Assert.Equal(prfs.Length, keys.Distinct().Count());
    }
}