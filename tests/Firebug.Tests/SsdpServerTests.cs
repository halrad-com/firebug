using System.Diagnostics;
using System.Net;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// The decisions <see cref="SsdpServer"/> makes about a search before it answers: who is
/// admitted, and how many answers may wait at once. The server is never started, so no
/// socket is opened and nothing is sent.
/// </summary>
public class SsdpServerTests
{
    private static readonly IPAddress Local = IPAddress.Parse("192.168.1.10");
    private static readonly IPAddress Mask24 = IPAddress.Parse("255.255.255.0");

    private static SsdpServer NewServer(List<(TraceLevel Level, string Message)>? log = null) =>
        new SsdpServer(
            "device-1",
            "urn:test:device:Thing:1",
            ip => $"http://{ip}:8080/device.xml",
            "test/1.0",
            log: log == null ? null : (level, message) => { lock (log) log.Add((level, message)); });

    [Fact]
    public void ASearchFromTheInterfacesSubnet_IsAdmitted()
    {
        using var server = NewServer();

        Assert.True(server.AdmitSearch(IPAddress.Parse("192.168.1.50"), Local, Mask24));
    }

    [Fact]
    public void ASearchFromAnotherSubnet_IsNotAdmitted_AndAFloodOfThemWritesOneLine()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        using var server = NewServer(log);

        for (var i = 1; i <= 200; i++)
        {
            Assert.False(server.AdmitSearch(IPAddress.Parse($"10.9.9.{i}"), Local, Mask24));
        }

        Assert.Single(log);
        Assert.Contains("10.9.9.1", log[0].Message);
    }

    [Fact]
    public void WhenTheInterfacesMaskIsNotKnown_ASearchFromAnySourceIsAdmitted()
    {
        using var server = NewServer();

        Assert.True(server.AdmitSearch(IPAddress.Parse("10.9.9.9"), Local, null!));
    }

    [Fact]
    public void ASourceFromAnotherSubnet_DoesNotUseUpTheRateLimitOfARealOne()
    {
        using var server = NewServer();

        // Off-subnet searches are turned away before the rate limiter counts them.
        for (var i = 0; i < 50; i++) server.AdmitSearch(IPAddress.Parse("10.9.9.9"), Local, Mask24);

        Assert.True(server.AdmitSearch(IPAddress.Parse("192.168.1.50"), Local, Mask24));
    }

    [Fact]
    public void ABan_AppliesFromTheNextSearch_AndLiftsWhenTheListIsCleared()
    {
        using var server = NewServer();
        var peer = IPAddress.Parse("192.168.1.50");

        Assert.True(server.AdmitSearch(peer, Local, Mask24));

        server.SetBannedPeers(new[] { "192.168.1.50", "not an address", " 192.168.1.51 " });
        Assert.False(server.AdmitSearch(peer, Local, Mask24));
        Assert.False(server.AdmitSearch(IPAddress.Parse("192.168.1.51"), Local, Mask24));
        Assert.True(server.AdmitSearch(IPAddress.Parse("192.168.1.52"), Local, Mask24));

        server.SetBannedPeers(null);
        Assert.True(server.AdmitSearch(peer, Local, Mask24));
    }

    [Fact]
    public void ABan_HoldsForEitherWrittenFormOfAnAddress()
    {
        using (var server = NewServer())
        {
            server.SetBannedPeers(new[] { "::ffff:192.168.1.50" });
            Assert.False(server.AdmitSearch(IPAddress.Parse("192.168.1.50"), Local, Mask24));
            Assert.True(server.AdmitSearch(IPAddress.Parse("192.168.1.52"), Local, Mask24));
        }

        var log = new List<(TraceLevel Level, string Message)>();
        using (var server = NewServer(log))
        {
            server.SetBannedPeers(new[] { "192.168.1.50" });
            Assert.False(server.AdmitSearch(IPAddress.Parse("::ffff:192.168.1.50"), Local, Mask24));
            lock (log) Assert.Contains(log, line => line.Message.Contains("banned peer"));
        }
    }

    [Fact]
    public async Task TheBanListCanBeReplaced_WhileSearchesAreBeingJudged()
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
        for (var i = 0; i < 20000; i++) server.AdmitSearch(peer, Local, Mask24);

        stop.Cancel();
        await swapper;
    }

    [Fact]
    public void AnswersWaitOnATimer_AndOnlySoManyWaitAtOnce()
    {
        using var server = NewServer();
        var ran = 0;

        var clock = Stopwatch.StartNew();
        for (var i = 0; i < SsdpServer.MaxSearchesInFlight; i++)
        {
            Assert.True(server.ScheduleAnswer(1500, () => Interlocked.Increment(ref ran)));
        }
        var schedulingMs = clock.ElapsedMilliseconds;

        // Scheduling waited for none of the delays, and nothing has been sent yet.
        Assert.True(schedulingMs < 1000, $"scheduling took {schedulingMs} ms");
        Assert.Equal(0, Volatile.Read(ref ran));
        Assert.Equal(SsdpServer.MaxSearchesInFlight, server.SearchesInFlight);

        // One more than the cap is dropped, and its answer is never sent.
        var extraRan = false;
        Assert.False(server.ScheduleAnswer(0, () => extraRan = true));
        Assert.Equal(SsdpServer.MaxSearchesInFlight, server.SearchesInFlight);

        // Every waiting answer is sent, and gives its place back.
        Assert.True(SpinWait.SpinUntil(() => server.SearchesInFlight == 0, 10000));
        Assert.Equal(SsdpServer.MaxSearchesInFlight, Volatile.Read(ref ran));
        Assert.False(extraRan);

        Assert.True(server.ScheduleAnswer(0, () => { }));
        Assert.True(SpinWait.SpinUntil(() => server.SearchesInFlight == 0, 10000));
    }

    [Fact]
    public void AnAnswerThatFails_StillGivesItsPlaceBack()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        using var server = NewServer(log);

        Assert.True(server.ScheduleAnswer(0, () => throw new InvalidOperationException("send failed")));

        Assert.True(SpinWait.SpinUntil(() => server.SearchesInFlight == 0, 10000));
        lock (log) Assert.Contains(log, l => l.Level == TraceLevel.Warning && l.Message.Contains("send failed"));
    }
}
