using System.Net;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// Which senders of a search get an answer, judged by the address the search says it came
/// from. Pure: the interface's address, its mask and this computer's own addresses are
/// passed in.
/// </summary>
public class LocalNetworkTests
{
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.10");
    private static readonly IPAddress Mask24 = IPAddress.Parse("255.255.255.0");
    private static readonly IPAddress[] Own =
    {
        IPAddress.Parse("192.168.1.10"),
        IPAddress.Parse("10.8.0.2"),
        IPAddress.Parse("fd00::5"),
    };

    [Theory]
    [InlineData("192.168.1.50", true)]      // on the interface's subnet
    [InlineData("192.168.1.10", true)]      // the interface itself
    [InlineData("192.168.2.50", false)]     // the subnet next door
    [InlineData("10.9.9.9", false)]         // another private network
    [InlineData("203.0.113.7", false)]      // a public address
    [InlineData("127.0.0.1", true)]         // loopback
    [InlineData("::1", true)]               // loopback
    [InlineData("fe80::1c2d:3e4f:5a6b:7c8d", true)]   // IPv6 link-local
    [InlineData("10.8.0.2", true)]          // this computer, on another interface
    [InlineData("fd00::5", true)]           // this computer, IPv6
    [InlineData("fd00::6", false)]          // someone else's IPv6 address
    [InlineData("::ffff:192.168.1.50", true)]    // IPv4 written as IPv6, on the subnet
    [InlineData("::ffff:192.168.2.50", false)]   // IPv4 written as IPv6, off the subnet
    [InlineData("::ffff:10.8.0.2", true)]        // this computer, written as IPv6
    public void ASearchIsAnswered_OnlyFromASourceInScope(string source, bool expected)
    {
        Assert.Equal(expected, LocalNetwork.IsSearchSourceInScope(IPAddress.Parse(source), Local, Mask24, Own));
    }

    [Theory]
    [InlineData("192.168.200.50", "255.255.0.0", true)]
    [InlineData("192.169.1.50", "255.255.0.0", false)]
    [InlineData("192.168.1.130", "255.255.255.128", false)]
    [InlineData("192.168.1.100", "255.255.255.128", true)]
    public void TheSubnetIsTheOneTheMaskGives(string source, string mask, bool expected)
    {
        Assert.Equal(expected, LocalNetwork.IsSearchSourceInScope(IPAddress.Parse(source), Local, IPAddress.Parse(mask), Own));
    }

    [Theory]
    [InlineData("192.168.2.50")]
    [InlineData("203.0.113.7")]
    [InlineData("fd00::6")]
    public void WithNoMask_EverySourceIsAnswered(string source)
    {
        Assert.True(LocalNetwork.IsSearchSourceInScope(IPAddress.Parse(source), Local, null!, Own));
    }

    [Fact]
    public void WithNoOwnAddresses_TheSubnetStillDecides()
    {
        Assert.True(LocalNetwork.IsSearchSourceInScope(IPAddress.Parse("192.168.1.50"), Local, Mask24, Array.Empty<IPAddress>()));
        Assert.False(LocalNetwork.IsSearchSourceInScope(IPAddress.Parse("10.8.0.2"), Local, Mask24, Array.Empty<IPAddress>()));
    }

    [Fact]
    public void Normalize_GivesOneFormPerAddress()
    {
        Assert.Equal(IPAddress.Parse("192.168.1.20"), LocalNetwork.Normalize(IPAddress.Parse("::ffff:192.168.1.20")));
        Assert.Equal(IPAddress.Parse("fe80::1"), LocalNetwork.Normalize(new IPAddress(IPAddress.Parse("fe80::1").GetAddressBytes(), 7)));
        Assert.Equal(IPAddress.Parse("192.168.1.20"), LocalNetwork.Normalize(IPAddress.Parse("192.168.1.20")));
    }

    [Fact]
    public void OwnAddresses_IncludeLoopback()
    {
        Assert.Contains(IPAddress.Loopback, LocalNetwork.OwnAddresses());
    }

    [Fact]
    public void AnAddressNoInterfaceHolds_HasNoMask()
    {
        Assert.Null(LocalNetwork.IPv4MaskOf(IPAddress.Parse("192.0.2.1")));
        Assert.Null(LocalNetwork.IPv4MaskOf(IPAddress.Parse("fe80::1")));
    }
}
