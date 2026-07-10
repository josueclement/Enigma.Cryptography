using System;
using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Tests.Support;
using Xunit;

namespace Enigma.Cryptography.Desktop.Tests.Helpers;

public class RsaKeyStoreTests
{
    [Fact]
    public void FreshStore_HasNoKeys()
    {
        var store = new RsaKeyStore();

        Assert.Null(store.PublicKey);
        Assert.Null(store.PrivateKey);
    }

    [Fact]
    public void SetKeyPair_SetsBothKeys_AndRaisesChangedOnce()
    {
        var store = new RsaKeyStore();
        var pair = PageViewModelFactory.CreateRsaKeyPair();
        var raised = 0;
        store.Changed += (_, _) => raised++;

        store.SetKeyPair(pair);

        Assert.Same(pair.Public, store.PublicKey);
        Assert.Same(pair.Private, store.PrivateKey);
        Assert.Equal(1, raised);
    }

    [Fact]
    public void SetPublicKey_SetsOnlyPublicKey_AndRaisesChanged()
    {
        var store = new RsaKeyStore();
        var pair = PageViewModelFactory.CreateRsaKeyPair();
        var raised = 0;
        store.Changed += (_, _) => raised++;

        store.SetPublicKey(pair.Public);

        Assert.Same(pair.Public, store.PublicKey);
        Assert.Null(store.PrivateKey);
        Assert.Equal(1, raised);
    }

    [Fact]
    public void SetPrivateKey_SetsOnlyPrivateKey_AndRaisesChanged()
    {
        var store = new RsaKeyStore();
        var pair = PageViewModelFactory.CreateRsaKeyPair();
        var raised = 0;
        store.Changed += (_, _) => raised++;

        store.SetPrivateKey(pair.Private);

        Assert.Same(pair.Private, store.PrivateKey);
        Assert.Null(store.PublicKey);
        Assert.Equal(1, raised);
    }

    [Fact]
    public void SetKeyPair_Null_ThrowsArgumentNullException()
    {
        var store = new RsaKeyStore();

        Assert.Throws<ArgumentNullException>(() => store.SetKeyPair(null!));
    }
}
