namespace Enigma.Cryptography.Otp;

/// <summary>
/// Defines HMAC-based One-Time Password (HOTP) operations as specified by RFC 4226. HOTP codes are
/// derived from a shared secret and a monotonically increasing counter. The secret, number of
/// digits, and hash algorithm are fixed when the service is created.
/// </summary>
public interface IHotpService
{
    /// <summary>
    /// Generates the HOTP code for the given counter value.
    /// </summary>
    /// <param name="counter">The counter (moving factor). Encoded as an 8-byte big-endian value per RFC 4226.</param>
    /// <returns>The zero-padded decimal code, with the number of digits configured on this service.</returns>
    string Generate(long counter);

    /// <summary>
    /// Verifies a code against the given counter, optionally checking a forward look-ahead window to
    /// tolerate counter drift (RFC 4226 §7.4). The comparison is constant-time and does not exit
    /// early within the window.
    /// </summary>
    /// <param name="code">The code to verify.</param>
    /// <param name="counter">The expected counter value (the start of the look-ahead window).</param>
    /// <param name="window">
    /// The number of additional counters to check ahead of <paramref name="counter"/>. The counters
    /// <c>counter</c> through <c>counter + window</c> (inclusive) are checked. Defaults to <c>0</c>
    /// (exact counter only). Must be non-negative.
    /// </param>
    /// <returns><c>true</c> if <paramref name="code"/> matches any counter in the window; otherwise <c>false</c>.</returns>
    bool Verify(string code, long counter, int window = 0);

    /// <summary>
    /// Verifies a code against the given counter and look-ahead window, and reports the counter that
    /// matched. A server can use the matched counter to advance its stored counter and reject
    /// replays (accept only codes whose counter is greater than the last accepted one).
    /// </summary>
    /// <param name="code">The code to verify.</param>
    /// <param name="counter">The expected counter value (the start of the look-ahead window).</param>
    /// <param name="window">
    /// The number of additional counters to check ahead of <paramref name="counter"/>. Must be non-negative.
    /// </param>
    /// <param name="matchedCounter">
    /// When this method returns <c>true</c>, the counter value that produced the matching code;
    /// otherwise <c>-1</c>.
    /// </param>
    /// <returns><c>true</c> if <paramref name="code"/> matches any counter in the window; otherwise <c>false</c>.</returns>
    bool Verify(string code, long counter, int window, out long matchedCounter);
}
