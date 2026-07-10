using Enigma.Cryptography.Desktop.Helpers;
using Enigma.Cryptography.Desktop.Tests.Support;
using Xunit;

namespace Enigma.Cryptography.Desktop.Tests.ViewModels;

/// <summary>
/// Verifies that <c>KeysPageViewModel</c> mirrors the shared <see cref="RsaKeyStore"/>: its status
/// properties are seeded from the store in the constructor and refreshed when the store raises
/// <see cref="RsaKeyStore.Changed"/> (the view model subscribes to it).
/// </summary>
public class KeysPageViewModelTests
{
    [Fact]
    public void FreshKeyStore_ReportsNoKeys()
    {
        var keyStore = new RsaKeyStore();
        var vm = PageViewModelFactory.Keys(keyStore);

        Assert.False(vm.HasPublicKey);
        Assert.False(vm.HasPrivateKey);
        Assert.Equal("No keys loaded — generate a pair or load a key.", vm.KeyStatusText);
    }

    [Fact]
    public void SettingKeyPair_UpdatesStatusViaKeyStoreEvent()
    {
        var keyStore = new RsaKeyStore();
        var vm = PageViewModelFactory.Keys(keyStore);

        keyStore.SetKeyPair(PageViewModelFactory.CreateRsaKeyPair());

        Assert.True(vm.HasPublicKey);
        Assert.True(vm.HasPrivateKey);
        Assert.Equal("Public + private keys loaded.", vm.KeyStatusText);
    }
}
