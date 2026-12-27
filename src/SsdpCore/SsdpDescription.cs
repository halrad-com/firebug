using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace SsdpCore
{
    /// <summary>
    /// Fetches and parses UPnP device descriptions — the XML document behind a
    /// discovered device's LOCATION URL — and fills the description fields on
    /// <see cref="SsdpDevice"/> (<c>FriendlyName</c>, <c>Manufacturer</c>,
    /// <c>ModelName</c>, <c>ModelDescription</c>, <c>PresentationUrl</c>).
    ///
    /// Device-agnostic by design: only the standard UPnP Device Architecture
    /// elements of the ROOT device are read, matched by local name so vendor
    /// namespace variations don't matter. Embedded (nested) devices are ignored.
    ///
    /// Never throws: a device that won't describe itself — timeout, HTTP error,
    /// malformed XML — simply stays unnamed, and the method returns false.
    ///
    /// LAN-scoped on purpose: LOCATION is attacker-controllable (any device on
    /// the multicast group chooses it), so fetches are refused unless the URL's
    /// host is an IP literal in private, link-local or ULA space. A discovery
    /// library has no business following a LAN advertisement out to the
    /// internet — or to a DNS name that can re-resolve anywhere.
    /// </summary>
    public static class SsdpDescription
    {
        /// <summary>Default per-fetch deadline (ms) — the single source for it.</summary>
        public const int DefaultTimeoutMs = 1500;

        // Description documents are a few KB; a malicious LOCATION should not
        // be able to make us buffer an arbitrary body. Oversized responses fail
        // into the ordinary stays-unnamed path.
        private const int MaxDescriptionBytes = 256 * 1024;

        // Redirects are legitimate (a device http->https'ing itself, a port
        // move) but must NEVER leave the LAN. Auto-follow stays OFF because it
        // is the UNVALIDATED path (.NET would follow up to 50 hops without
        // re-checking the target); FetchAsync follows redirects itself,
        // pushing EVERY hop through the same LAN-scope gate as the original
        // LOCATION. A device that needs more hops than this is broken.
        private const int MaxRedirectHops = 3;

        // Why a URL outside private, link-local and unique-local space is refused, as the log says it.
        private const string NotLanScoped = "not a LAN-scoped IP URL";

        // The ports RefuseOwnAddressOnPorts names. Replaced whole on every call and never
        // changed in place, so a reader that has taken the reference has a stable set.
        private static volatile HashSet<int> _refusedOwnPorts = new HashSet<int>();

        // One shared client for all fetches (socket pooling); per-call deadlines
        // come from a linked CancellationTokenSource, not HttpClient.Timeout.
        private static readonly HttpClient _http = new HttpClient(
            new HttpClientHandler { AllowAutoRedirect = false })
        {
            MaxResponseContentBufferSize = MaxDescriptionBytes
        };

        /// <summary>
        /// Fetch and parse the description XML at <paramref name="device"/>.Location.
        /// On success the device's description fields are populated and
        /// <see cref="SsdpDevice.DescriptionFetched"/> is set.
        /// </summary>
        /// <param name="device">A discovered device with a LOCATION URL.</param>
        /// <param name="timeoutMs">Per-fetch deadline. Keep it short — description
        /// fetches usually run in bulk after a scan, and one dead device must not
        /// stall the batch.</param>
        /// <param name="cancellationToken">Optional external cancellation.</param>
        /// <param name="log">Optional logging callback (failures log at Verbose).</param>
        /// <returns>true if the description was fetched and parsed.</returns>
        /// <remarks>
        /// The fetch is refused (returns false) unless the LOCATION host is an
        /// IP literal in: 10/8, 172.16/12, 192.168/16, 169.254/16 (IPv4, mapped
        /// IPv6 unwrapped), fe80::/10 or fc00::/7 (IPv6). DNS names, loopback,
        /// CGNAT (100.64/10) and everything else are refused. Redirects are
        /// followed at most 3 hops, each re-validated by the same rule.
        /// A URL at one of this computer's own addresses is refused as well when
        /// its port is one named with <see cref="RefuseOwnAddressOnPorts"/>.
        /// </remarks>
        public static Task<bool> FetchAsync(
            SsdpDevice device,
            int timeoutMs = DefaultTimeoutMs,
            CancellationToken cancellationToken = default,
            Action<TraceLevel, string> log = null)
        {
            return FetchCoreAsync(device, timeoutMs, cancellationToken, log, _http, _refusedOwnPorts, LocalNetwork.OwnAddresses);
        }

        /// <summary>
        /// Name the ports on this computer that a description fetch must not reach. A
        /// LOCATION, or a redirect target, whose address is one of this computer's own
        /// addresses and whose port is one of these is refused. A program that serves HTTP
        /// on this computer passes its own listener ports, so that a device on the network
        /// cannot have the fetch call the program back as a local caller. Other ports on
        /// this computer stay reachable, so a device that runs on the same computer is
        /// still named.
        /// </summary>
        /// <param name="ports">The ports to refuse. Replaces the ports named before; null
        /// or empty clears them, and then no own address is refused.</param>
        /// <remarks>Safe to call at any time, from any thread. A fetch already running
        /// keeps the ports it started with.</remarks>
        public static void RefuseOwnAddressOnPorts(IEnumerable<int> ports)
        {
            var set = new HashSet<int>();
            if (ports != null)
            {
                foreach (var port in ports) set.Add(port);
            }
            // The set is never changed after this; readers take the reference once.
            _refusedOwnPorts = set;
        }

        /// <summary>The ports named by <see cref="RefuseOwnAddressOnPorts"/>, as they stand now.</summary>
        internal static ICollection<int> RefusedOwnPorts => _refusedOwnPorts;

        /// <summary>
        /// The fetch itself, with what the public overload takes from the process passed
        /// in: the HTTP client, the refused ports, and how this computer's own addresses
        /// are read.
        /// </summary>
        internal static async Task<bool> FetchCoreAsync(
            SsdpDevice device,
            int timeoutMs,
            CancellationToken cancellationToken,
            Action<TraceLevel, string> log,
            HttpClient http,
            ICollection<int> refusedOwnPorts,
            Func<ICollection<IPAddress>> readOwnAddresses)
        {
            log = SsdpTrace.Wrap(log);
            if (device == null || string.IsNullOrEmpty(device.Location))
                return false;
            if (timeoutMs <= 0)
            {
                // CancelAfter(0) leaves no budget and a negative value throws —
                // name the caller's mistake instead of a generic fetch failure.
                log(TraceLevel.Verbose, $"Refusing description fetch — invalid timeoutMs {timeoutMs}");
                return false;
            }

            // This computer's addresses are read once for this fetch and serve every
            // redirect hop; they change over time, so the next fetch reads them again.
            // Nothing is read while no port is refused. Left null when they cannot be
            // read, which refuses any URL on a refused port.
            ICollection<IPAddress> ownAddresses = null;
            if (refusedOwnPorts != null && refusedOwnPorts.Count > 0)
            {
                try { ownAddresses = readOwnAddresses(); }
                catch { ownAddresses = null; }
            }

            if (!IsLanScopedLocation(device.Location, refusedOwnPorts, ownAddresses, out var locationUri, out var refusal))
            {
                log(TraceLevel.Verbose, $"Refusing description fetch — LOCATION is {refusal}: {device.Location}");
                return false;
            }

            try
            {
                byte[] bytes;
                using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    // ONE deadline for the whole redirect chain — the clock is
                    // never reset per hop, so a batch of fetches still costs
                    // one timeout, redirects or not.
                    cts.CancelAfter(timeoutMs);
                    var current = locationUri;
                    HttpResponseMessage response = null;
                    try
                    {
                        for (var hop = 0; ; hop++)
                        {
                            // Default completion option buffers the whole body, so
                            // the deadline covers the read as well as the connect.
                            response = await http.GetAsync(current, cts.Token).ConfigureAwait(false);
                            var status = (int)response.StatusCode;
                            var isRedirect = status == 301 || status == 302 || status == 303
                                          || status == 307 || status == 308;
                            if (!isRedirect) break;

                            if (hop >= MaxRedirectHops)
                            {
                                log(TraceLevel.Verbose, $"Refusing description fetch — redirect chain exceeds {MaxRedirectHops} hops at {current}");
                                return false;
                            }
                            var location = response.Headers.Location;
                            if (location == null)
                            {
                                log(TraceLevel.Verbose, $"Refusing description fetch — redirect without Location from {current}");
                                return false;
                            }
                            // Resolve against the CURRENT uri so relative redirects
                            // work — a relative Location keeps the already-validated
                            // IP-literal host and passes the gate naturally.
                            var next = location.IsAbsoluteUri ? location : new Uri(current, location);
                            if (!IsLanScopedLocation(next.AbsoluteUri, refusedOwnPorts, ownAddresses, out var validated, out var redirectRefusal))
                            {
                                log(TraceLevel.Verbose, redirectRefusal == NotLanScoped
                                    ? $"Refusing off-LAN redirect from {current} to {next}"
                                    : $"Refusing redirect from {current} to {next} — the target is {redirectRefusal}");
                                return false;
                            }
                            response.Dispose();
                            response = null;
                            current = validated;
                        }

                        response.EnsureSuccessStatusCode();
                        // Bytes, not ReadAsStringAsync: embedded devices routinely
                        // send Content-Type charsets .NET rejects as invalid (WiiM
                        // and GUPnP both send charset="utf-8" WITH quotes, which
                        // throws on .NET Framework). The header is untrustworthy.
                        bytes = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                    }
                    finally
                    {
                        response?.Dispose();
                    }
                }

                // XDocument.Load(Stream) does full BOM *and* XML-declaration
                // encoding detection natively — a plain BOM-sniffed UTF-8 read
                // silently mojibakes <?xml encoding="iso-8859-1"?> documents and
                // fails BOM-less UTF-16. DTDs stay prohibited by default (XXE-safe).
                var doc = XDocument.Load(new System.IO.MemoryStream(bytes));
                // First <device> in document order is the root device; embedded
                // devices sit deeper inside its <deviceList> and come later.
                var root = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "device");
                if (root == null)
                {
                    log(TraceLevel.Verbose, $"No <device> element in description at {device.Location}");
                    return false;
                }

                // Direct children only — a root device must not inherit an
                // embedded sub-device's name.
                string Child(string name) =>
                    root.Elements().FirstOrDefault(e => e.Name.LocalName == name)?.Value.Trim();

                device.FriendlyName = Child("friendlyName");
                device.Manufacturer = Child("manufacturer");
                device.ModelName = Child("modelName");
                device.ModelDescription = Child("modelDescription");
                device.PresentationUrl = Child("presentationURL");
                device.DescriptionFetched = true;
                return true;
            }
            catch (Exception ex)
            {
                log(TraceLevel.Verbose, $"Description fetch failed for {device.Location}: {ex.Message}");
                return false;
            }
        }

        // LOCATION must be an http(s) URL whose host is an IP LITERAL in
        // private (RFC 1918), link-local (169.254/16, fe80::/10) or unique-local
        // (fc00::/7) space. DNS names are refused outright — a hostname can
        // resolve anywhere, including back out to the internet, and a discovery
        // library has no business following a LAN advertisement off the LAN.
        //
        // On top of that, a URL at one of this computer's own addresses is refused when
        // its port is one of refusedOwnPorts. ownAddresses is the set to compare with, in
        // the form LocalNetwork.Normalize gives; null means the addresses could not be
        // read, and then every URL on a refused port is refused.
        //
        // refusal says why, in words that follow "is": null when the URL is accepted.
        internal static bool IsLanScopedLocation(
            string location,
            ICollection<int> refusedOwnPorts,
            ICollection<IPAddress> ownAddresses,
            out Uri uri,
            out string refusal)
        {
            uri = null;
            refusal = NotLanScoped;
            if (!Uri.TryCreate(location, UriKind.Absolute, out var parsed)) return false;
            if (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps) return false;
            if (!IPAddress.TryParse(parsed.Host.Trim('[', ']'), out var ip)) return false;

            // A dual-stack device may advertise an IPv4-mapped IPv6 literal
            // (http://[::ffff:10.0.0.5]/). Unwrap it so the IPv4 rules apply —
            // and rewrite the URI onto the plain IPv4 form, because net48's HTTP
            // stack cannot connect to a v4-mapped literal at all (measured: curl
            // reaches it, HttpClient errors before sending).
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
                try { parsed = new UriBuilder(parsed) { Host = ip.ToString() }.Uri; }
                catch { return false; }
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = ip.GetAddressBytes();
                var ok = b[0] == 10
                      || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                      || (b[0] == 192 && b[1] == 168)
                      || (b[0] == 169 && b[1] == 254);
                if (!ok) return false;
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = ip.GetAddressBytes();
                var uniqueLocal = (b[0] & 0xFE) == 0xFC;
                if (!ip.IsIPv6LinkLocal && !uniqueLocal) return false;
            }
            else
            {
                return false;
            }

            if (refusedOwnPorts != null && refusedOwnPorts.Contains(parsed.Port))
            {
                if (ownAddresses == null)
                {
                    refusal = $"on port {parsed.Port}, which is refused on this computer's own addresses, and those addresses could not be read";
                    return false;
                }
                if (ownAddresses.Contains(LocalNetwork.Normalize(ip)))
                {
                    refusal = $"this computer's own address on port {parsed.Port}, which is refused";
                    return false;
                }
            }

            uri = parsed;
            refusal = null;
            return true;
        }
    }
}
