using System;
using Org.BouncyCastle.Crypto;

namespace Enigma.Cryptography.Desktop.Helpers;

/// <summary>
/// Thin in-memory holder for the RSA key material shared between the Keys page (which generates or
/// loads keys) and the RSA page (which encrypts / decrypts / signs / verifies with them). Registered as a
/// singleton so both page view models see the same keys; raises <see cref="Changed"/> whenever the loaded
/// public or private key changes so a page can reflect availability without polling.
/// </summary>
/// <remarks>
/// This is deliberately an app-internal helper, not a shared crypto layer (see the FEATURE-002 plan): it
/// only carries the currently-loaded BouncyCastle key parameters between two pages.
/// </remarks>
public sealed class RsaKeyStore
{
    /// <summary>The currently loaded public key, or <c>null</c> if none has been generated / loaded.</summary>
    public AsymmetricKeyParameter? PublicKey { get; private set; }

    /// <summary>The currently loaded private key, or <c>null</c> if none has been generated / loaded.</summary>
    public AsymmetricKeyParameter? PrivateKey { get; private set; }

    /// <summary>Raised after any change to <see cref="PublicKey"/> or <see cref="PrivateKey"/>.</summary>
    public event EventHandler? Changed;

    /// <summary>Stores both keys of a freshly generated pair, replacing whatever was loaded before.</summary>
    public void SetKeyPair(AsymmetricCipherKeyPair keyPair)
    {
        if (keyPair is null) throw new ArgumentNullException(nameof(keyPair));

        PublicKey = keyPair.Public;
        PrivateKey = keyPair.Private;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Replaces the loaded public key.</summary>
    public void SetPublicKey(AsymmetricKeyParameter publicKey)
    {
        PublicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Replaces the loaded private key.</summary>
    public void SetPrivateKey(AsymmetricKeyParameter privateKey)
    {
        PrivateKey = privateKey ?? throw new ArgumentNullException(nameof(privateKey));
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
