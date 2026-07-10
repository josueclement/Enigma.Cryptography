namespace Enigma.Cryptography.Otp;

/// <summary>
/// Identifies the HMAC hash algorithm used by an OTP (HOTP/TOTP) generator. The value selects the
/// underlying HMAC digest and is serialized into the <c>algorithm</c> parameter of an otpauth URI.
/// </summary>
public enum OtpHashAlgorithm
{
    /// <summary>HMAC-SHA1. The RFC 4226 / RFC 6238 default and the algorithm assumed by most authenticator apps.</summary>
    Sha1,

    /// <summary>HMAC-SHA256.</summary>
    Sha256,

    /// <summary>HMAC-SHA512.</summary>
    Sha512
}
