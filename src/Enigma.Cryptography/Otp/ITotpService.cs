using System;

namespace Enigma.Cryptography.Otp;

/// <summary>
/// Defines time-based One-Time Password (TOTP) operations as specified by RFC 6238. TOTP derives a
/// code from a shared secret and the current time, by converting the time into an HOTP counter
/// (RFC 4226). The secret, number of digits, time step, and hash algorithm are fixed when the
/// service is created.
/// </summary>
public interface ITotpService
{
    /// <summary>
    /// Generates the TOTP code for the given point in time.
    /// </summary>
    /// <param name="timestamp">
    /// The point in time to generate the code for. When <c>null</c>, the current UTC time
    /// (<see cref="DateTimeOffset.UtcNow"/>) is used.
    /// </param>
    /// <returns>The zero-padded decimal code, with the number of digits configured on this service.</returns>
    string Generate(DateTimeOffset? timestamp = null);

    /// <summary>
    /// Verifies a code against the given point in time, checking a symmetric window of time steps
    /// on either side to tolerate clock drift (RFC 6238 §5.2). The comparison is constant-time and
    /// does not exit early within the window.
    /// </summary>
    /// <param name="code">The code to verify.</param>
    /// <param name="window">
    /// The number of time steps to check on each side of the current step. A window of <c>1</c>
    /// (the default) checks the previous, current, and next steps. Must be non-negative.
    /// </param>
    /// <param name="timestamp">
    /// The reference point in time. When <c>null</c>, the current UTC time is used.
    /// </param>
    /// <returns><c>true</c> if <paramref name="code"/> matches any step in the window; otherwise <c>false</c>.</returns>
    bool Verify(string code, int window = 1, DateTimeOffset? timestamp = null);

    /// <summary>
    /// Verifies a code against the given point in time and window, and reports the time step that
    /// matched. A server can use the matched step to reject replays (accept only codes whose step is
    /// greater than the last accepted one).
    /// </summary>
    /// <param name="code">The code to verify.</param>
    /// <param name="window">
    /// The number of time steps to check on each side of the current step. Must be non-negative.
    /// </param>
    /// <param name="matchedStep">
    /// When this method returns <c>true</c>, the time step (counter) that produced the matching
    /// code; otherwise <c>-1</c>.
    /// </param>
    /// <param name="timestamp">
    /// The reference point in time. When <c>null</c>, the current UTC time is used.
    /// </param>
    /// <returns><c>true</c> if <paramref name="code"/> matches any step in the window; otherwise <c>false</c>.</returns>
    bool Verify(string code, int window, out long matchedStep, DateTimeOffset? timestamp = null);

    /// <summary>
    /// Gets the number of seconds remaining until the current time step ends (and the code rolls
    /// over to the next one).
    /// </summary>
    /// <param name="timestamp">
    /// The reference point in time. When <c>null</c>, the current UTC time is used.
    /// </param>
    /// <returns>
    /// The remaining seconds in the current time step, in the range 1 to the configured time step
    /// length (inclusive).
    /// </returns>
    int GetRemainingSeconds(DateTimeOffset? timestamp = null);
}
