using System.Diagnostics;
using System.Net;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// The decisions <see cref="WsdServer"/> makes about a Probe before it answers. The server
/// is never started, so no socket is opened and nothing is sent.
/// </summary>
public class WsdServerTests
{
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.10");
    private static readonly IPAddress Mask24 = IPAddress.Parse("255.255.255.0");

    private static WsdServer NewServer(List<(TraceLevel Level, string Message)>? log = null) =>
        new WsdServer(
            "device-1",
            ip => $"http://{ip}:8080/wsd",
            log == null ? null : (level, message) => { lock (log) log.Add((level, message)); });

    [Fact]
    public void TheRateLimit_AllowsFiveInAWindow_AndOpensANewWindowAfterIt()
    {
        using var server = NewServer();
        long now = 10_000;
        server.RateLimitClock = () => now;

        for (var i = 0; i < 5; i++) Assert.True(server.CheckRateLimit("192.168.1.50"));
        Assert.False(server.CheckRateLimit("192.168.1.50"));

        now += 1000;
        Assert.True(server.CheckRateLimit("192.168.1.50"));
    }

    [Fact]
    public void TheRateLimit_StillOpensANewWindow_PastTheReachOfA32BitTickCount()
    {
        using var server = NewServer();

        // Just under 24.9 days of milliseconds, where a 32-bit tick count turns negative.
        long now = int.MaxValue - 500L;
        server.RateLimitClock = () => now;

        for (var i = 0; i < 5; i++) Assert.True(server.CheckRateLimit("192.168.1.50"));
        Assert.False(server.CheckRateLimit("192.168.1.50"));

        // 1.1 seconds later, on the far side of that point: a new window, not a refusal.
        now = int.MaxValue + 600L;
        Assert.True(server.CheckRateLimit("192.168.1.50"));

        // And the limit still holds inside the new window.
        for (var i = 0; i < 4; i++) Assert.True(server.CheckRateLimit("192.168.1.50"));
        Assert.False(server.CheckRateLimit("192.168.1.50"));
    }

    [Fact]
    public void AProbeFromTheInterfacesSubnet_IsAdmitted()
    {
        using var server = NewServer();

        Assert.True(server.AdmitProbe(IPAddress.Parse("192.168.1.50"), Local, Mask24));
    }

    [Fact]
    public void AProbeFromAnotherSubnet_IsNotAdmitted_AndAFloodOfThemWritesOneLine()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        using var server = NewServer(log);

        for (var i = 1; i <= 200; i++)
        {
            Assert.False(server.AdmitProbe(IPAddress.Parse($"10.9.9.{i}"), Local, Mask24));
        }

        Assert.Single(log);
        Assert.Contains("10.9.9.1", log[0].Message);
    }

    [Fact]
    public void WhenTheInterfacesMaskIsNotKnown_AProbeFromAnySourceIsAdmitted()
    {
        using var server = NewServer();

        Assert.True(server.AdmitProbe(IPAddress.Parse("10.9.9.9"), Local, null!));
    }

    [Fact]
    public void ABan_AppliesFromTheNextProbe_AndLiftsWhenTheListIsCleared()
    {
        using var server = NewServer();
        var peer = IPAddress.Parse("192.168.1.50");

        Assert.True(server.AdmitProbe(peer, Local, Mask24));

        server.SetBannedPeers(new[] { "192.168.1.50", "not an address", " 192.168.1.51 " });
        Assert.False(server.AdmitProbe(peer, Local, Mask24));
        Assert.False(server.AdmitProbe(IPAddress.Parse("192.168.1.51"), Local, Mask24));
        Assert.True(server.AdmitProbe(IPAddress.Parse("192.168.1.52"), Local, Mask24));

        server.SetBannedPeers(null);
        Assert.True(server.AdmitProbe(peer, Local, Mask24));
    }

    [Fact]
    public void ABan_HoldsForEitherWrittenFormOfAnAddress()
    {
        using (var server = NewServer())
        {
            server.SetBannedPeers(new[] { "::ffff:192.168.1.50" });
            Assert.False(server.AdmitProbe(IPAddress.Parse("192.168.1.50"), Local, Mask24));
            Assert.True(server.AdmitProbe(IPAddress.Parse("192.168.1.52"), Local, Mask24));
        }

        var log = new List<(TraceLevel Level, string Message)>();
        using (var server = NewServer(log))
        {
            server.SetBannedPeers(new[] { "192.168.1.50" });
            Assert.False(server.AdmitProbe(IPAddress.Parse("::ffff:192.168.1.50"), Local, Mask24));
            lock (log) Assert.Contains(log, line => line.Message.Contains("banned peer"));
        }
    }

    [Fact]
    public void ABannedPeersProbes_WriteOneLine_NotOnePerProbe()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        using var server = NewServer(log);
        server.SetBannedPeers(new[] { "192.168.1.50" });
        lock (log) log.Clear();

        for (var i = 0; i < 200; i++) server.AdmitProbe(IPAddress.Parse("192.168.1.50"), Local, Mask24);

        Assert.Single(log);
    }

    [Fact]
    public async Task TheBanListCanBeReplaced_WhileProbesAreBeingJudged()
    {
        using var server = NewServer();
        var peer = IPAddress.Parse("192.168.1.50");
        using var stop = new CancellationTokenSource();

        var swapper = Task.Run(() =>
        {
            var banned = false;
            while (!stop.IsCancellationRequested)
            {
                banned = !banned;
                server.SetBannedPeers(banned ? new[] { "192.168.1.50" } : Array.Empty<string>());
            }
        });

        // Each call sees either the old list or the new one, and none throws.
        for (var i = 0; i < 20000; i++) server.AdmitProbe(peer, Local, Mask24);

        stop.Cancel();
        await swapper;
    }
}
