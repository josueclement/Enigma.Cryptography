using Enigma.Cryptography.Desktop.Tests.Support;
using Xunit;

namespace Enigma.Cryptography.Desktop.Tests.ViewModels;

/// <summary>
/// Constructs every page view model (those deriving from <c>PageViewModelBase</c>) with the headless
/// service fakes and real core-library factories, asserting each is created cleanly and starts idle
/// (<c>IsBusy == false</c>). Commands that would build Avalonia controls are never invoked.
/// </summary>
public class ViewModelConstructionTests
{
    [Fact]
    public void BlockCipherPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.BlockCipher();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void StreamCipherPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.StreamCipher();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void HashPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Hash();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void HmacPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Hmac();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void KdfPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Kdf();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void DataEncodingPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.DataEncoding();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void RandomBytesPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.RandomBytes();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void PaddingPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Padding();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void StreamToolsPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.StreamTools();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void OtpPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Otp();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void KeysPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Keys();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void RsaPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Rsa();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void PqcPageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.Pqc();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void X509PageViewModel_Constructs_NotBusy()
    {
        var vm = PageViewModelFactory.X509();
        Assert.NotNull(vm);
        Assert.False(vm.IsBusy);
    }
}
