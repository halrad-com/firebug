using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace SsdpCore
{
    /// <summary>
    /// The receive loop the discovery responders run on each listener socket. A datagram
    /// of any size fits the buffer, and a failed receive does not end the loop: only the
    /// responder stopping, or its socket being closed, does.
    /// </summary>
    internal static class UdpReceiveLoop
    {
        /// <summary>Larger than the largest UDP datagram, so a receive never fails for size.</summary>
        internal const int BufferSize = 64 * 1024;

        /// <summary>How long the loop waits after a failed receive before the next one.</summary>
        internal const int ErrorPauseMs = 100;

        /// <summary>One blocking receive into <paramref name="buffer"/>; returns the datagram's length.</summary>
        internal delegate int Receive(byte[] buffer, ref EndPoint remote);

        /// <summary>
        /// Receive datagrams until <paramref name="running"/> turns false or the socket is
        /// disposed. Each datagram is handed to <paramref name="onDatagram"/> in the
        /// loop's own buffer, which the next receive overwrites. A run of failed receives
        /// writes one warning, at its first failure, and one line when receiving works
        /// again; the loop pauses after each failure so a socket that keeps failing does
        /// not occupy a processor.
        /// </summary>
        /// <param name="name">Names the listener in log lines.</param>
        /// <param name="receive">One blocking receive on the listener socket.</param>
        /// <param name="running">False once the responder is stopping.</param>
        /// <param name="onDatagram">Gets the buffer, the datagram's length and its sender.</param>
        /// <param name="log">The responder's log callback.</param>
        /// <param name="pause">Waits the given milliseconds. Null sleeps the thread.</param>
        internal static void Run(
            string name,
            Receive receive,
            Func<bool> running,
            Action<byte[], int, EndPoint> onDatagram,
            Action<TraceLevel, string> log,
            Action<int> pause = null)
        {
            if (pause == null) pause = Thread.Sleep;
            var buffer = new byte[BufferSize];
            int failures = 0;

            while (running())
            {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                int length;

                try
                {
                    length = receive(buffer, ref remote);
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // Closing the socket to stop the responder also fails the receive.
                    if (!running()) break;

                    if (failures == 0)
                    {
                        log(TraceLevel.Warning, $"{name}: receive failed, still listening: {ex.Message}");
                    }
                    failures++;
                    pause(ErrorPauseMs);
                    continue;
                }

                if (failures > 0)
                {
                    log(TraceLevel.Info, $"{name}: receiving again after {failures} failed receive(s)");
                    failures = 0;
                }

                if (length == 0) continue;

                onDatagram(buffer, length, remote);
            }
        }

        /// <summary>
        /// On Windows, a datagram sent to a port nobody listens on comes back as a
        /// connection reset on the sending socket's next receive. A responder answers from
        /// its listener socket, so one answer to a closed port would fail the listener's
        /// receive. This turns that report off for the socket. Does nothing on another
        /// platform, and never throws.
        /// </summary>
        internal static void DisableConnectionReset(Socket socket, Action<TraceLevel, string> log)
        {
            if (socket == null) return;
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return;

            // SIO_UDP_CONNRESET, with a false argument.
            const int SioUdpConnReset = unchecked((int)0x9800000C);
            try
            {
                socket.IOControl(SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null);
            }
            catch (Exception ex)
            {
                log?.Invoke(TraceLevel.Warning, $"Could not turn off UDP connection-reset reports: {ex.Message}");
            }
        }
    }
}
