using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// The receive loop the SSDP and WS-Discovery responders run on their listener sockets.
/// The loop's decisions are driven with a scripted receive; the socket half runs on
/// loopback only.
/// </summary>
public class UdpReceiveLoopTests
{
    [Fact]
    public void AFailedReceive_DoesNotEndTheLoop_AndEachRunOfFailuresWritesOneWarning()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        var pauses = new List<int>();
        var handled = new List<int>();
        var call = 0;

        UdpReceiveLoop.Run(
            "test listener",
            (byte[] buffer, ref EndPoint remote) =>
            {
                call++;
                if (call <= 3) throw new SocketException((int)SocketError.ConnectionReset);
                if (call == 4) return 7;
                if (call == 5) throw new SocketException((int)SocketError.MessageSize);
                if (call == 6) return 9;
                throw new ObjectDisposedException("socket");
            },
            () => true,
            (buffer, length, remote) => handled.Add(length),
            (level, message) => log.Add((level, message)),
            pauses.Add);

        // Both datagrams that followed a failure were still handled.
        Assert.Equal(new[] { 7, 9 }, handled);

        // Four failures in two runs: two warnings, and a line each time receiving resumed.
        Assert.Equal(2, log.Count(l => l.Level == TraceLevel.Warning));
        Assert.Contains(log, l => l.Level == TraceLevel.Info && l.Message.Contains("after 3 failed"));
        Assert.Contains(log, l => l.Level == TraceLevel.Info && l.Message.Contains("after 1 failed"));

        // The loop waited after every failure and never after a good receive.
        Assert.Equal(new[] { UdpReceiveLoop.ErrorPauseMs, UdpReceiveLoop.ErrorPauseMs, UdpReceiveLoop.ErrorPauseMs, UdpReceiveLoop.ErrorPauseMs }, pauses);
    }

    [Fact]
    public void AFailedReceive_WhileTheResponderIsStopping_EndsTheLoopQuietly()
    {
        var log = new List<(TraceLevel Level, string Message)>();
        var pauses = new List<int>();
        var running = true;
        var calls = 0;

        UdpReceiveLoop.Run(
            "test listener",
            (byte[] buffer, ref EndPoint remote) =>
            {
                calls++;
                running = false;   // Stop closes the socket, which is what fails the receive
                throw new SocketException((int)SocketError.Interrupted);
            },
            () => running,
            (buffer, length, remote) => { },
            (level, message) => log.Add((level, message)),
            pauses.Add);

        Assert.Equal(1, calls);
        Assert.Empty(log);
        Assert.Empty(pauses);
    }

    [Fact]
    public void ADisposedSocket_EndsTheLoop_EvenWhileRunning()
    {
        var calls = 0;

        UdpReceiveLoop.Run(
            "test listener",
            (byte[] buffer, ref EndPoint remote) =>
            {
                calls++;
                throw new ObjectDisposedException("socket");
            },
            () => true,
            (buffer, length, remote) => { },
            (level, message) => { },
            _ => { });

        Assert.Equal(1, calls);
    }

    [Fact]
    public void AnEmptyDatagram_IsNotHandedOn()
    {
        var handled = new List<int>();
        var call = 0;

        UdpReceiveLoop.Run(
            "test listener",
            (byte[] buffer, ref EndPoint remote) =>
            {
                call++;
                if (call == 1) return 0;
                if (call == 2) return 5;
                throw new ObjectDisposedException("socket");
            },
            () => true,
            (buffer, length, remote) => handled.Add(length),
            (level, message) => { },
            _ => { });

        Assert.Equal(new[] { 5 }, handled);
    }

    [Fact]
    public void OnLoopback_ADatagramLargerThanAnyOldBufferArrives_AndAnAnswerToAClosedPortDoesNotFailTheNextReceive()
    {
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        UdpReceiveLoop.DisableConnectionReset(listener, null!);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var listenerEndPoint = (IPEndPoint)listener.LocalEndPoint!;

        // A loopback port nobody listens on: bound once to learn a free number, then closed.
        int closedPort;
        using (var once = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            once.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            closedPort = ((IPEndPoint)once.LocalEndPoint!).Port;
        }

        var running = true;
        var log = new ConcurrentQueue<(TraceLevel Level, string Message)>();
        using var lengths = new BlockingCollection<int>();
        var thread = new Thread(() => UdpReceiveLoop.Run(
            "loopback listener",
            (byte[] buffer, ref EndPoint remote) => listener.ReceiveFrom(buffer, 0, buffer.Length, SocketFlags.None, ref remote),
            () => Volatile.Read(ref running),
            (buffer, length, remote) => lengths.Add(length),
            (level, message) => log.Enqueue((level, message))))
        {
            IsBackground = true
        };
        thread.Start();

        try
        {
            // What a responder does when the searcher has already gone: answer from the
            // listener socket to a port that is closed. Windows reports that back.
            listener.SendTo(new byte[] { 1 }, new IPEndPoint(IPAddress.Loopback, closedPort));
            Thread.Sleep(250);

            using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sender.SendTo(new byte[9000], listenerEndPoint);

            Assert.True(lengths.TryTake(out var received, 5000), "the datagram did not arrive");
            Assert.Equal(9000, received);
            Assert.DoesNotContain(log, l => l.Level == TraceLevel.Warning);
        }
        finally
        {
            Volatile.Write(ref running, false);
            listener.Close();
        }

        Assert.True(thread.Join(5000), "the loop did not end when the socket closed");
    }

    [Fact]
    public void TheBuffer_HoldsTheLargestUdpDatagram()
    {
        Assert.True(UdpReceiveLoop.BufferSize >= 65535);
    }
}
