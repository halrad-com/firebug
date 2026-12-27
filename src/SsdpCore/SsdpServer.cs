using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SsdpCore
{
    /// <summary>
    /// SSDP server for advertising a device via NOTIFY messages and responding to M-SEARCH requests.
    /// This is the "announce our presence on the network" side of SSDP.
    /// </summary>
    public class SsdpServer : IDisposable
    {
        private readonly Action<TraceLevel, string> _log;
        private readonly string _uuid;
        private readonly string _deviceType;
        private readonly Func<string, string> _getLocationUrl;  // Takes local IP, returns full URL
        private readonly string _serverString;
        private readonly List<string> _additionalTypes;
        private readonly Random _random = new Random();

        private List<SocketContext> _sockets;
        private List<Timer> _notifyTimers;
        private bool _running;
        private bool _disposed;

        // Rate limiting: track requests per source IP
        private readonly Dictionary<string, RateLimitEntry> _rateLimits = new Dictionary<string, RateLimitEntry>();
        private readonly object _rateLimitLock = new object();
        private const int MaxRequestsPerSecond = 5;
        private const int RateLimitWindowMs = 1000;

        // Explicit, user-curated banned peers. M-SEARCH from these is dropped silently
        // before the reply delay / response composition. No heuristics, no auto-add.
        private HashSet<IPAddress> _bannedPeers = new HashSet<IPAddress>();
        private readonly object _bannedPeersLock = new object();

        /// <summary>
        /// The most searches that can be waiting out their reply delay at one time, over
        /// all interfaces. Each waiting search holds a timer and the datagrams it will
        /// send, so this bounds the memory and the burst of answers a flood of searches
        /// can build up. A search that arrives while this many are waiting is dropped.
        /// One sender is held to <see cref="MaxRequestsPerSecond"/> and waits half a second
        /// at most, so reaching this takes more than a dozen control points all searching
        /// at their limit in the same half second.
        /// </summary>
        internal const int MaxSearchesInFlight = 64;
        private int _searchesInFlight;

        // This computer's own addresses, read at each start. A search from one of them is
        // answered whatever subnet the address is on.
        private volatile HashSet<IPAddress> _ownAddresses = new HashSet<IPAddress>();

        // Dropped searches can arrive as fast as packets do; each kind gets one line, then
        // at most one a minute carrying the count.
        private readonly LogThrottle _scopeDropLog = new LogThrottle();
        private readonly LogThrottle _capDropLog = new LogThrottle();

        private class RateLimitEntry
        {
            public int Count;
            public int WindowStart;
        }

        /// <summary>
        /// Cache-control max-age in seconds (default: 30 minutes)
        /// </summary>
        public int MaxAge { get; set; } = SsdpConstants.DefaultMaxAge;

        /// <summary>
        /// Interval between NOTIFY alive messages (should be less than MaxAge)
        /// Default is MaxAge / 2 to ensure at least 2 advertisements per expiry period
        /// </summary>
        public TimeSpan NotifyInterval => TimeSpan.FromSeconds(MaxAge / 2);

        /// <summary>
        /// Initial burst interval for faster discovery at startup (default: 30 seconds)
        /// </summary>
        public TimeSpan InitialBurstInterval { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Create a new SSDP server for advertising a device
        /// </summary>
        /// <param name="uuid">Device UUID (without "uuid:" prefix)</param>
        /// <param name="deviceType">Primary device type (e.g., "urn:halrad-com:device:MBXHub:1")</param>
        /// <param name="getLocationUrl">Function that returns the device description URL for a given local IP</param>
        /// <param name="serverString">SERVER header value (use SsdpMessage.BuildServerString)</param>
        /// <param name="additionalTypes">Additional service types to advertise (optional)</param>
        /// <param name="log">Optional logging callback</param>
        public SsdpServer(
            string uuid,
            string deviceType,
            Func<string, string> getLocationUrl,
            string serverString,
            IEnumerable<string> additionalTypes = null,
            Action<TraceLevel, string> log = null)
        {
            _uuid = uuid ?? throw new ArgumentNullException(nameof(uuid));
            _deviceType = deviceType ?? throw new ArgumentNullException(nameof(deviceType));
            _getLocationUrl = getLocationUrl ?? throw new ArgumentNullException(nameof(getLocationUrl));
            _serverString = serverString ?? throw new ArgumentNullException(nameof(serverString));
            _additionalTypes = additionalTypes != null ? new List<string>(additionalTypes) : new List<string>();
            _log = SsdpTrace.Wrap(log);
        }

        /// <summary>
        /// Start advertising the device (sends NOTIFY, listens for M-SEARCH)
        /// </summary>
        public void Start()
        {
            if (_running) return;

            _log(TraceLevel.Info, "Starting SSDP server");

            var addresses = GetLocalAddresses();
            if (addresses.Count == 0)
            {
                _log(TraceLevel.Warning, "No network interfaces found for SSDP");
                return;
            }

            try
            {
                _ownAddresses = LocalNetwork.OwnAddresses();
            }
            catch (Exception ex)
            {
                _ownAddresses = new HashSet<IPAddress>();
                _log(TraceLevel.Warning, $"Could not list this computer's own addresses; a search from one of them is judged by subnet alone: {ex.Message}");
            }

            _sockets = new List<SocketContext>();
            _notifyTimers = new List<Timer>();
            _running = true;  // Set BEFORE starting threads to avoid race condition
            var multicastGroup = IPAddress.Parse(SsdpConstants.MulticastAddress);

            foreach (var address in addresses)
            {
                try
                {
                    var context = new SocketContext { Address = address, Mask = LocalNetwork.IPv4MaskOf(address) };
                    if (context.Mask == null)
                    {
                        _log(TraceLevel.Info, $"No subnet mask found for {address}; searches arriving there are answered whatever their source");
                    }

                    // Create listener socket for receiving M-SEARCH requests
                    var listenerSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    listenerSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    listenerSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Broadcast, true);
                    listenerSocket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, SsdpConstants.MulticastTtl);
                    // Answers leave from this socket; one sent to a closed port must not fail its next receive.
                    UdpReceiveLoop.DisableConnectionReset(listenerSocket, _log);
                    listenerSocket.Bind(new IPEndPoint(address, SsdpConstants.Port));
                    listenerSocket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                        new MulticastOption(multicastGroup, address));
                    context.ListenerSocket = listenerSocket;

                    // Create notify socket for sending NOTIFY messages
                    var notifySocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    notifySocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    notifySocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Broadcast, true);
                    notifySocket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, SsdpConstants.MulticastTtl);
                    notifySocket.Bind(new IPEndPoint(address, SsdpConstants.Port));
                    context.NotifySocket = notifySocket;

                    _sockets.Add(context);

                    // Start listener thread
                    var thread = new Thread(ListenForMSearch)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.BelowNormal,
                        Name = $"SSDP-Listen-{address}"
                    };
                    context.ListenerThread = thread;
                    thread.Start(context);

                    _log(TraceLevel.Info, $"SSDP server bound to {address}");
                }
                catch (Exception ex)
                {
                    _log(TraceLevel.Warning, $"Failed to bind SSDP to {address}: {ex.Message}");
                }
            }

            // Send initial byebye (clears stale entries) then alive burst
            foreach (var ctx in _sockets)
            {
                try
                {
                    SendNotify(ctx, isAlive: false);
                    Thread.Sleep(50);
                }
                catch (Exception ex)
                {
                    _log(TraceLevel.Warning, $"Failed to send initial byebye: {ex.Message}");
                }

                // Start periodic NOTIFY timer
                var timer = new Timer(OnNotifyTimer, ctx, (int)InitialBurstInterval.TotalMilliseconds, (int)NotifyInterval.TotalMilliseconds);
                _notifyTimers.Add(timer);
            }

            // Send startup burst of NOTIFY alive messages
            // UPnP spec recommends sending 2-3 announcements at random intervals
            // This helps ensure Windows and other clients discover us immediately
            SendStartupBurst();
        }

        /// <summary>
        /// Stop advertising the device (sends byebye, stops listening)
        /// </summary>
        public void Stop()
        {
            if (!_running) return;

            _log(TraceLevel.Info, "Stopping SSDP server");
            _running = false;

            // Dispose timers first to stop new notifications
            if (_notifyTimers != null)
            {
                foreach (var timer in _notifyTimers)
                {
                    try { timer?.Dispose(); }
                    catch (Exception ex)
                    {
                        _log(TraceLevel.Warning, $"Error disposing timer: {ex.Message}");
                    }
                }
                _notifyTimers.Clear();
            }

            // Send byebye and close sockets
            if (_sockets != null)
            {
                foreach (var ctx in _sockets)
                {
                    // Try to send byebye notification
                    try
                    {
                        SendNotify(ctx, isAlive: false);
                    }
                    catch (Exception ex)
                    {
                        _log(TraceLevel.Warning, $"Error sending byebye: {ex.Message}");
                    }

                    // Close sockets to unblock listeners
                    try
                    {
                        ctx.ListenerSocket?.Close();
                    }
                    catch (Exception ex)
                    {
                        _log(TraceLevel.Warning, $"Error closing listener socket: {ex.Message}");
                    }

                    try
                    {
                        ctx.NotifySocket?.Close();
                    }
                    catch (Exception ex)
                    {
                        _log(TraceLevel.Warning, $"Error closing notify socket: {ex.Message}");
                    }
                }

                // Wait for all listener threads to terminate (with timeout)
                foreach (var ctx in _sockets)
                {
                    if (ctx.ListenerThread != null && ctx.ListenerThread.IsAlive)
                    {
                        if (!ctx.ListenerThread.Join(2000))
                        {
                            _log(TraceLevel.Warning, $"Listener thread for {ctx.Address} did not terminate in time");
                            // Thread will terminate eventually when socket operations fail
                        }
                    }
                }

                _sockets.Clear();
            }

            // Clear rate limit tracking
            lock (_rateLimitLock)
            {
                _rateLimits.Clear();
            }

            _log(TraceLevel.Info, "SSDP server stopped");
        }

        /// <summary>
        /// Send NOTIFY alive messages immediately (manual refresh)
        /// </summary>
        public void SendAlive()
        {
            if (!_running || _sockets == null) return;

            foreach (var ctx in _sockets)
            {
                try
                {
                    SendNotify(ctx, isAlive: true);
                }
                catch (Exception ex)
                {
                    _log(TraceLevel.Warning, $"Failed to send NOTIFY alive: {ex.Message}");
                }
            }
        }

        /// <summary>
        /// Send a burst of NOTIFY alive messages at startup to ensure discovery.
        /// UPnP spec recommends 2-3 announcements at random intervals.
        /// </summary>
        private void SendStartupBurst()
        {
            // Send initial announcement immediately
            _log(TraceLevel.Info, "Sending startup NOTIFY burst (1/3)");
            SendAlive();

            // Schedule additional announcements on background thread
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    // Second announcement after 1-2 seconds
                    Thread.Sleep(1000 + _random.Next(1000));
                    if (!_running) return;
                    _log(TraceLevel.Info, "Sending startup NOTIFY burst (2/3)");
                    SendAlive();

                    // Third announcement after another 2-3 seconds
                    Thread.Sleep(2000 + _random.Next(1000));
                    if (!_running) return;
                    _log(TraceLevel.Info, "Sending startup NOTIFY burst (3/3)");
                    SendAlive();
                }
                catch (Exception ex)
                {
                    _log(TraceLevel.Warning, $"Startup burst error: {ex.Message}");
                }
            });
        }

        private void OnNotifyTimer(object state)
        {
            if (!_running) return;

            var ctx = (SocketContext)state;
            try
            {
                SendNotify(ctx, isAlive: true);
            }
            catch (Exception ex)
            {
                _log(TraceLevel.Warning, $"NOTIFY timer error: {ex.Message}");
            }
        }

        private void SendNotify(SocketContext ctx, bool isAlive)
        {
            var host = ctx.Address.ToString();
            var location = _getLocationUrl(host);

            // Announce root device
            SendNotifyMessage(ctx.NotifySocket, host, "upnp:rootdevice",
                SsdpMessage.BuildUsn(_uuid, "upnp:rootdevice"), location, isAlive);

            // Announce UUID
            SendNotifyMessage(ctx.NotifySocket, host, $"uuid:{_uuid}",
                $"uuid:{_uuid}", location, isAlive);

            // Announce device type
            SendNotifyMessage(ctx.NotifySocket, host, _deviceType,
                SsdpMessage.BuildUsn(_uuid, _deviceType), location, isAlive);

            // Announce additional types (services)
            foreach (var serviceType in _additionalTypes)
            {
                SendNotifyMessage(ctx.NotifySocket, host, serviceType,
                    SsdpMessage.BuildUsn(_uuid, serviceType), location, isAlive);
            }
        }

        private void SendNotifyMessage(Socket socket, string host, string nt, string usn, string location, bool isAlive)
        {
            try
            {
                string message = isAlive
                    ? SsdpMessage.BuildNotifyAlive(location, nt, usn, _serverString, MaxAge)
                    : SsdpMessage.BuildNotifyByeBye(nt, usn);

                var bytes = Encoding.ASCII.GetBytes(message);
                var multicastEp = new IPEndPoint(IPAddress.Parse(SsdpConstants.MulticastAddress), SsdpConstants.Port);
                socket.SendTo(bytes, multicastEp);

                _log(TraceLevel.Verbose, $"Sent NOTIFY {(isAlive ? "alive" : "byebye")} for {nt}");
            }
            catch (Exception ex)
            {
                _log(TraceLevel.Warning, $"SendNotifyMessage failed: {ex.Message}");
            }

            Thread.Sleep(50);  // Brief pause between messages per UPnP spec
        }

        private void ListenForMSearch(object state)
        {
            var ctx = (SocketContext)state;
            var host = ctx.Address.ToString();

            _log(TraceLevel.Info, $"SSDP listening on {host}");

            UdpReceiveLoop.Run(
                $"SSDP listener on {host}",
                (byte[] buffer, ref EndPoint remoteEp) =>
                    ctx.ListenerSocket.ReceiveFrom(buffer, 0, buffer.Length, SocketFlags.None, ref remoteEp),
                () => _running,
                (buffer, length, remoteEp) =>
                {
                    var message = Encoding.ASCII.GetString(buffer, 0, length);

                    // Only process M-SEARCH requests
                    if (!SsdpMessage.IsMSearch(message)) return;

                    // The search is judged here, on the listener thread; only the delayed
                    // answer of an accepted one is handed to a timer.
                    try
                    {
                        ProcessMSearch(ctx, message, remoteEp, host);
                    }
                    catch (Exception ex)
                    {
                        _log(TraceLevel.Warning, $"Error processing M-SEARCH: {ex.Message}");
                    }
                },
                _log);

            _log(TraceLevel.Info, $"SSDP listener stopped on {host}");
        }

        /// <summary>
        /// Whether a search from <paramref name="source"/>, received on the interface that
        /// holds <paramref name="localAddress"/>, is looked at any further: the source is
        /// not banned, is in scope for that interface, and is inside its rate limit.
        /// </summary>
        internal bool AdmitSearch(IPAddress source, IPAddress localAddress, IPAddress ipv4Mask)
        {
            // Banned peers: drop before any work — no parse, no reply delay, no response.
            if (source != null && IsBanned(source))
            {
                _log(TraceLevel.Verbose, $"Ignored M-SEARCH from banned peer {source}");
                return false;
            }

            // An answer goes to the address the search names as its source, so a source
            // that is not on this interface's subnet gets none.
            if (source != null && !LocalNetwork.IsSearchSourceInScope(source, localAddress, ipv4Mask, _ownAddresses))
            {
                if (_scopeDropLog.ShouldLog(out var heldBack))
                {
                    _log(TraceLevel.Info, $"Ignored M-SEARCH from {source}: not on the subnet of {localAddress}{LogThrottle.Suffix(heldBack)}");
                }
                return false;
            }

            // Rate limiting: check if this source IP is sending too many requests
            var sourceIp = source?.ToString() ?? "unknown";
            if (!CheckRateLimit(sourceIp))
            {
                _log(TraceLevel.Warning, $"Rate limit exceeded for {sourceIp}, dropping M-SEARCH");
                return false;
            }

            return true;
        }

        /// <summary>The number of searches waiting out their reply delay right now.</summary>
        internal int SearchesInFlight => Volatile.Read(ref _searchesInFlight);

        /// <summary>
        /// Run <paramref name="send"/> after <paramref name="delayMs"/>, on a timer, so no
        /// thread waits out the delay. False, with nothing scheduled, when
        /// <see cref="MaxSearchesInFlight"/> answers are already waiting.
        /// </summary>
        internal bool ScheduleAnswer(int delayMs, Action send)
        {
            if (Interlocked.Increment(ref _searchesInFlight) > MaxSearchesInFlight)
            {
                Interlocked.Decrement(ref _searchesInFlight);
                return false;
            }

            Task.Delay(delayMs).ContinueWith(_ =>
            {
                try
                {
                    send();
                }
                catch (Exception ex)
                {
                    _log(TraceLevel.Warning, $"Error answering M-SEARCH: {ex.Message}");
                }
                finally
                {
                    Interlocked.Decrement(ref _searchesInFlight);
                }
            }, TaskScheduler.Default);

            return true;
        }

        private void ProcessMSearch(SocketContext ctx, string message, EndPoint remoteEp, string host)
        {
            var sourceAddr = (remoteEp as IPEndPoint)?.Address;
            if (!AdmitSearch(sourceAddr, ctx.Address, ctx.Mask)) return;

            var headers = SsdpMessage.ParseHeaders(message);

            // Validate required headers
            if (!headers.TryGetValue("MAN", out var man) ||
                !man.Equals("\"ssdp:discover\"", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!headers.TryGetValue("ST", out var st))
            {
                return;
            }

            // Parse MX for response delay
            int mx = 1;
            if (headers.TryGetValue("MX", out var mxStr) && int.TryParse(mxStr, out var parsedMx) && parsedMx > 0)
            {
                mx = Math.Min(parsedMx, 5);  // Cap at 5 seconds
            }

            var uuid = $"uuid:{_uuid}";

            // Determine what to respond with: each entry is a search target and its USN
            var answers = new List<KeyValuePair<string, string>>();
            if (st.Equals("ssdp:all", StringComparison.OrdinalIgnoreCase))
            {
                // Respond with everything
                answers.Add(new KeyValuePair<string, string>("upnp:rootdevice", SsdpMessage.BuildUsn(_uuid, "upnp:rootdevice")));
                answers.Add(new KeyValuePair<string, string>(uuid, uuid));
                answers.Add(new KeyValuePair<string, string>(_deviceType, SsdpMessage.BuildUsn(_uuid, _deviceType)));

                foreach (var serviceType in _additionalTypes)
                {
                    answers.Add(new KeyValuePair<string, string>(serviceType, SsdpMessage.BuildUsn(_uuid, serviceType)));
                }
            }
            else if (st.Equals("upnp:rootdevice", StringComparison.OrdinalIgnoreCase) ||
                     st.Equals(_deviceType, StringComparison.OrdinalIgnoreCase))
            {
                answers.Add(new KeyValuePair<string, string>(st, SsdpMessage.BuildUsn(_uuid, st)));
            }
            else if (st.Equals(uuid, StringComparison.OrdinalIgnoreCase))
            {
                answers.Add(new KeyValuePair<string, string>(st, uuid));
            }
            else
            {
                // Check additional types
                foreach (var serviceType in _additionalTypes)
                {
                    if (st.Equals(serviceType, StringComparison.OrdinalIgnoreCase))
                    {
                        answers.Add(new KeyValuePair<string, string>(st, SsdpMessage.BuildUsn(_uuid, st)));
                        break;
                    }
                }
            }

            if (answers.Count == 0) return;

            // The answer waits a random part of the searcher's MX, as SSDP asks.
            var socket = ctx.ListenerSocket;
            var scheduled = ScheduleAnswer(_random.Next(mx * 100), () =>
            {
                var location = _getLocationUrl(host);
                foreach (var answer in answers)
                {
                    SendSearchResponse(socket, remoteEp, host, answer.Key, answer.Value, location);
                }
            });

            if (!scheduled && _capDropLog.ShouldLog(out var heldBack))
            {
                _log(TraceLevel.Warning, $"{MaxSearchesInFlight} searches are already waiting for their answer; dropped an M-SEARCH from {sourceAddr}{LogThrottle.Suffix(heldBack)}");
            }
        }

        private void SendSearchResponse(Socket socket, EndPoint remoteEp, string host, string st, string usn, string location)
        {
            try
            {
                var message = SsdpMessage.BuildSearchResponse(location, st, usn, _serverString, MaxAge);
                var bytes = Encoding.ASCII.GetBytes(message);
                socket.SendTo(bytes, remoteEp);

                _log(TraceLevel.Verbose, $"Sent M-SEARCH response for {st} to {remoteEp}");
            }
            catch (Exception ex)
            {
                _log(TraceLevel.Warning, $"Failed to send search response: {ex.Message}");
            }
        }

        private List<IPAddress> GetLocalAddresses()
        {
            var addresses = new List<IPAddress>();

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    var props = ni.GetIPProperties();
                    foreach (var addr in props.UnicastAddresses)
                    {
                        if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            addresses.Add(addr.Address);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _log(TraceLevel.Error, $"Failed to enumerate network interfaces: {ex.Message}");
            }

            return addresses;
        }

        /// <summary>
        /// Check if a source IP is within rate limits.
        /// Returns true if request is allowed, false if rate limit exceeded.
        /// </summary>
        private bool CheckRateLimit(string sourceIp)
        {
            var now = Environment.TickCount;

            lock (_rateLimitLock)
            {
                if (_rateLimits.TryGetValue(sourceIp, out var entry))
                {
                    // Check if we're still in the same window
                    if (now - entry.WindowStart < RateLimitWindowMs)
                    {
                        entry.Count++;
                        if (entry.Count > MaxRequestsPerSecond)
                        {
                            return false; // Rate limit exceeded
                        }
                    }
                    else
                    {
                        // New window, reset count
                        entry.WindowStart = now;
                        entry.Count = 1;
                    }
                }
                else
                {
                    // First request from this IP
                    _rateLimits[sourceIp] = new RateLimitEntry { Count = 1, WindowStart = now };
                }

                // Cleanup old entries periodically (every ~100 requests)
                if (_rateLimits.Count > 100)
                {
                    var expiredKeys = new List<string>();
                    foreach (var kvp in _rateLimits)
                    {
                        if (now - kvp.Value.WindowStart > RateLimitWindowMs * 10)
                        {
                            expiredKeys.Add(kvp.Key);
                        }
                    }
                    foreach (var key in expiredKeys)
                    {
                        _rateLimits.Remove(key);
                    }
                }
            }

            return true;
        }

        /// <summary>
        /// Replace the banned-peer set. M-SEARCH from these addresses is dropped silently.
        /// Pass an empty collection (or null) to clear. Unparseable entries are ignored.
        /// An address is banned in whichever form it is written or seen: an IPv4 address
        /// written as IPv6 (::ffff:a.b.c.d) is the IPv4 address.
        /// </summary>
        public void SetBannedPeers(IEnumerable<string> ips)
        {
            var set = new HashSet<IPAddress>();
            if (ips != null)
            {
                foreach (var s in ips)
                {
                    if (string.IsNullOrWhiteSpace(s)) continue;
                    if (IPAddress.TryParse(s.Trim(), out var ip))
                        set.Add(LocalNetwork.Normalize(ip));
                }
            }
            lock (_bannedPeersLock) { _bannedPeers = set; }
            _log(TraceLevel.Info, $"SSDP banned-peer list updated: {set.Count} entries");
        }

        private bool IsBanned(IPAddress addr)
        {
            if (addr == null) return false;
            var one = LocalNetwork.Normalize(addr);
            lock (_bannedPeersLock) { return _bannedPeers.Contains(one); }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }

        private class SocketContext
        {
            public IPAddress Address;
            public IPAddress Mask;  // Subnet mask of Address; null when it could not be learned
            public Socket ListenerSocket;
            public Socket NotifySocket;
            public Thread ListenerThread;
        }
    }
}
