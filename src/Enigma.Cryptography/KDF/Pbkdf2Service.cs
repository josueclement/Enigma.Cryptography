using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System.Text;

namespace Enigma.Cryptography.KDF;

/// <summary>
/// Provides functionality for generating cryptographic keys using PBKDF2 (Password-Based Key Derivation Function 2).
/// </summary>
/// <remarks>
/// PBKDF2 is a key derivation function that is part of RSA's PKCS #5 v2.0 standard.
/// It applies a pseudorandom function (an HMAC over a digest) to the input password along with a salt value,
/// and repeats the process multiple times to produce a derived key, which can then be used as a cryptographic key.
///
/// This implementation uses the BouncyCastle library's PKCS5S2ParametersGenerator internally. The pseudorandom
/// function defaults to HMAC-SHA-1 for backward compatibility and is selectable via <see cref="Pbkdf2Prf"/>.
/// </remarks>
public sealed class Pbkdf2Service : IPbkdf2Service
{
    /// <inheritdoc />
    public byte[] GenerateKey(int size, string password, byte[] salt, int iterations = 600_000, Pbkdf2Prf prf = Pbkdf2Prf.HmacSha1)
    {
        if (size <= 0) throw new ArgumentException("Size must be greater than zero.", nameof(size));
        if (password is null) throw new ArgumentNullException(nameof(password));
        if (salt is null) throw new ArgumentNullException(nameof(salt));
        if (iterations <= 0) throw new ArgumentException("Iterations must be greater than zero.", nameof(iterations));

        var passwordBytes = Encoding.UTF8.GetBytes(password);

        try
        {
            var generator = new Pkcs5S2ParametersGenerator(CreateDigest(prf));
            generator.Init(passwordBytes, salt, iterations);

            var keyParameter = (KeyParameter)generator.GenerateDerivedParameters("AES", size * 8);
            return keyParameter.GetKey();
        }
        finally
        {
            Array.Clear(passwordBytes, 0, passwordBytes.Length);
        }
    }

    private static IDigest CreateDigest(Pbkdf2Prf prf) => prf switch
    {
        Pbkdf2Prf.HmacSha1 => new Sha1Digest(),
        Pbkdf2Prf.HmacSha256 => new Sha256Digest(),
        Pbkdf2Prf.HmacSha384 => new Sha384Digest(),
        Pbkdf2Prf.HmacSha512 => new Sha512Digest(),
        _ => throw new ArgumentOutOfRangeException(nameof(prf), prf, "Unsupported PBKDF2 PRF."),
    };
}