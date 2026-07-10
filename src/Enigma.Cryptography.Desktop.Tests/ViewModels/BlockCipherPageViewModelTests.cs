using Enigma.Cryptography.Desktop.Tests.Support;
using Xunit;

namespace Enigma.Cryptography.Desktop.Tests.ViewModels;

/// <summary>
/// Exercises <c>BlockCipherPageViewModel</c>'s mode-driven selector properties. The mode dropdown order is
/// 0 = ECB, 1 = CBC, 2 = SIC (CTR), 3 = GCM, and the source computes:
/// <c>ShowPadding = mode is 0 or 1</c>, <c>ShowIv = mode is not 0</c>, <c>ShowGcmParams = mode is 3</c>.
/// </summary>
public class BlockCipherPageViewModelTests
{
    [Theory]
    [InlineData(0, true, false, false)]   // ECB: padded, no IV, no GCM params
    [InlineData(1, true, true, false)]    // CBC: padded, IV, no GCM params
    [InlineData(2, false, true, false)]   // SIC (CTR): no padding, IV, no GCM params
    [InlineData(3, false, true, true)]    // GCM: no padding, IV, GCM params
    public void ModeSelectors_ReflectSelectedMode(
        int modeIndex, bool showPadding, bool showIv, bool showGcmParams)
    {
        var vm = PageViewModelFactory.BlockCipher();

        vm.SelectedModeIndex = modeIndex;

        Assert.Equal(showPadding, vm.ShowPadding);
        Assert.Equal(showIv, vm.ShowIv);
        Assert.Equal(showGcmParams, vm.ShowGcmParams);
    }

    [Fact]
    public void DefaultMode_IsEcb_ShowsPaddingOnly()
    {
        var vm = PageViewModelFactory.BlockCipher();

        // SelectedModeIndex defaults to 0 (ECB).
        Assert.Equal(0, vm.SelectedModeIndex);
        Assert.True(vm.ShowPadding);
        Assert.False(vm.ShowIv);
        Assert.False(vm.ShowGcmParams);
    }
}
