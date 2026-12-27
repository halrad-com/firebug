using System.Net;
using System.Net.NetworkInformation;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// The wire bytes <see cref="MdnsScanner"/> sends, and the match rule it applies to what
/// comes back. Both are pure; neither opens a socket.
///
/// <para><b>Why the query bytes are pinned to the bit.</b> With the unicast-response bit
/// set (QCLASS 0x8001) Google Cast receivers answer unicast to port 5353, and on Windows a
/// unicast datagram to that port is delivered to the DNS Client service, which bound it
/// first — never to the scanner's socket. Measured 2026-09-24 on one box with the scanner's
/// own bind recipe: 0 of 4 Cast receivers with the bit, 4 of 4 without. Devialet and HTTP
/// responders answered multicast regardless, which is why the bit sat there unnoticed.</para>
/// </summary>
public class MdnsScannerTests
{
    [Fact]
    public void PtrQuery_AsksForAMulticastReply_TheUnicastResponseBitIsClear()
    {
        var q = MdnsScanner.BuildPtrQuery("_googlecast._tcp.local");

        // The question is the last four bytes: QTYPE, QCLASS.
        var qtype = (q[q.Length - 4] << 8) | q[q.Length - 3];
        var qclass = (q[q.Length - 2] << 8) | q[q.Length - 1];

        Assert.Equal(12, qtype);                       // PTR
        Assert.Equal(0x0001, qclass);                  // IN, and nothing else
        Assert.Equal(0, q[q.Length - 2] & 0x80);       // the unicast-response bit, by name
    }

    [Fact]
    public void PtrQuery_HeaderIsAStandardQueryWithOneQuestion()
    {
        var q = MdnsScanner.BuildPtrQuery("_googlecast._tcp.local");

        Assert.Equal(0, (q[0] << 8) | q[1]);           // ID 0, the mDNS convention
        Assert.Equal(0, (q[2] << 8) | q[3]);           // flags: standard query
        Assert.Equal(1, (q[4] << 8) | q[5]);           // QDCOUNT
        Assert.Equal(0, (q[6] << 8) | q[7]);           // ANCOUNT
        Assert.Equal(0, (q[8] << 8) | q[9]);           // NSCOUNT
        Assert.Equal(0, (q[10] << 8) | q[11]);         // ARCOUNT
    }

    [Theory]
    [InlineData("_googlecast._tcp.local")]
    [InlineData("_googlecast._tcp.local.")]
    [InlineData("_googlecast._tcp")]
    public void PtrQuery_NameIsLengthPrefixedLabelsEndingInLocal(string serviceType)
    {
        var q = MdnsScanner.BuildPtrQuery(serviceType);

        var expected = new List<byte>();
        foreach (var label in new[] { "_googlecast", "_tcp", "local" })
        {
            expected.Add((byte)label.Length);
            expected.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        expected.Add(0);

        var name = q.Skip(12).Take(q.Length - 12 - 4).ToArray();
        Assert.Equal(expected.ToArray(), name);
    }

    [Theory]
    [InlineData("S3-811102bce6c36c2428a2f953f89b69bc._googlecast._tcp.local", "_googlecast._tcp", true)]
    [InlineData("S3-811102bce6c36c2428a2f953f89b69bc._googlecast._tcp.local.", "_googlecast._tcp.local", true)]
    [InlineData("_googlecast._tcp.local", "_googlecast._tcp", true)]
    [InlineData("_printer._sub._http._tcp.local", "_http._tcp", true)]          // DNS-SD subtype, label boundary
    [InlineData("Phantom._devialet._tcp.local", "_googlecast._tcp", false)]
    [InlineData("_tcp.local", "_devialet._tcp.local", false)]                   // the old substring hole
    [InlineData("x_googlecast._tcp.local", "_googlecast._tcp", false)]         // suffix only on a label boundary
    [InlineData("", "_googlecast._tcp", false)]
    public void PtrMatchesType_IsAnchoredOnTheWholeType(string ptr, string query, bool expected)
    {
        Assert.Equal(expected, MdnsScanner.PtrMatchesType(ptr, query));
    }

    // Which adapters the query leaves on. A bare send lets Windows pick one by lowest
    // multicast route metric; measured 2026-09-26 on a box whose lowest-metric adapter was
    // a dead self-assigned 169.254.x link, every Cast scan found 0 receivers. The scanner
    // now sends on each live IPv4 adapter explicitly (IP_MULTICAST_IF).

    [Fact]
    public void TheQueryGoesOutEveryLiveAdapter_AndNeverASelfAssignedOne()
    {
        var adapters = new[]
        {
            ("Ethernet", OperationalStatus.Up, NetworkInterfaceType.Ethernet, (IEnumerable<IPAddress>)new[] { IPAddress.Parse("169.254.184.187") }),
            ("Ethernet 2", OperationalStatus.Up, NetworkInterfaceType.Ethernet, new[] { IPAddress.Parse("192.168.1.20") }),
            ("vEthernet (WSL)", OperationalStatus.Up, NetworkInterfaceType.Ethernet, new[] { IPAddress.Parse("172.27.176.1") }),
            ("Wi-Fi", OperationalStatus.Down, NetworkInterfaceType.Wireless80211, new[] { IPAddress.Parse("10.0.0.5") }),
            ("Loopback", OperationalStatus.Up, NetworkInterfaceType.Loopback, new[] { IPAddress.Loopback }),
            ("v6 only", OperationalStatus.Up, NetworkInterfaceType.Ethernet, new[] { IPAddress.Parse("fe80::1") }),
        };
        var sent = MdnsScanner.SendAddresses(adapters).Select(s => s.Address.ToString()).ToArray();
        Assert.Equal(new[] { "192.168.1.20", "172.27.176.1" }, sent);
    }

    [Fact]
    public void NoLiveAdapter_MeansNoAddresses_SoTheScanFallsBackToTheDefaultSend()
    {
        var adapters = new[] { ("Ethernet", OperationalStatus.Up, NetworkInterfaceType.Ethernet, (IEnumerable<IPAddress>)new[] { IPAddress.Parse("169.254.1.1") }) };
        Assert.Empty(MdnsScanner.SendAddresses(adapters));
    }

    // How results are keyed. A Google Cast speaker group is announced by its lead speaker,
    // at the leader's IP, under its own instance name and port. Keyed by IP (the default,
    // which the Devialet scan relies on) one of the two is dropped; keyed by instance name
    // both survive.

    private static MdnsService Svc(string name, string ip, ushort port) => new MdnsService
    {
        Name = name, IPAddress = ip, Port = port, HostName = name + ".local", ServiceType = "_googlecast._tcp",
    };

    private static List<MdnsService> Keyed(MdnsScanKey key, params MdnsService[] services)
    {
        var results = new Dictionary<string, MdnsService>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in services) MdnsScanner.TryAddResult(results, s, key);
        return results.Values.ToList();
    }

    [Fact]
    public void TwoInstancesOnOneIp_KeyedByIp_TheFirstWins()
    {
        var leader = Svc("Nest-Audio-aaa", "192.168.1.30", 8009);
        var group = Svc("Google-Cast-Group-bbb", "192.168.1.30", 32187);
        var found = Keyed(MdnsScanKey.IpAddress, leader, group);
        Assert.Same(leader, Assert.Single(found));
    }

    [Fact]
    public void TwoInstancesOnOneIp_KeyedByInstanceName_BothSurvive()
    {
        var leader = Svc("Nest-Audio-aaa", "192.168.1.30", 8009);
        var group = Svc("Google-Cast-Group-bbb", "192.168.1.30", 32187);
        var found = Keyed(MdnsScanKey.InstanceName, leader, group);
        Assert.Equal(2, found.Count);
        Assert.Contains(leader, found);
        Assert.Contains(group, found);
    }

    [Fact]
    public void TheSameInstanceTwice_KeyedByInstanceName_IsReportedOnce()
    {
        // Each scan sends its query twice, so a receiver answers twice.
        var first = Svc("Nest-Audio-aaa", "192.168.1.30", 8009);
        var again = Svc("Nest-Audio-aaa", "192.168.1.30", 8009);
        var found = Keyed(MdnsScanKey.InstanceName, first, again);
        Assert.Same(first, Assert.Single(found));
    }

    // How long a name may be. DNS allows 255 bytes on the wire for one name: every label's
    // length byte and text, plus the zero byte that ends it. Compression pointers let a
    // small packet spell a name far longer than that, even an endless one, so the reader
    // stops at the limit and the record is passed over.

    private static byte[] Name(params string[] labels)
    {
        var bytes = new List<byte>();
        foreach (var label in labels)
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        bytes.Add(0);
        return bytes.ToArray();
    }

    private static byte[] Record(byte[] ownerName, ushort type, byte[] data)
    {
        var bytes = new List<byte>(ownerName);
        bytes.AddRange(new byte[] { (byte)(type >> 8), (byte)type });       // TYPE
        bytes.AddRange(new byte[] { 0, 1 });                                // CLASS IN
        bytes.AddRange(new byte[] { 0, 0, 0, 120 });                        // TTL
        bytes.AddRange(new byte[] { (byte)(data.Length >> 8), (byte)data.Length });
        bytes.AddRange(data);
        return bytes.ToArray();
    }

    private static byte[] Response(params byte[][] records)
    {
        var bytes = new List<byte>
        {
            0, 0,                                                   // ID
            0x84, 0x00,                                             // a response
            0, 0,                                                   // QDCOUNT
            (byte)(records.Length >> 8), (byte)records.Length,      // ANCOUNT
            0, 0, 0, 0,                                             // NSCOUNT, ARCOUNT
        };
        foreach (var record in records) bytes.AddRange(record);
        return bytes.ToArray();
    }

    private static readonly string Label63 = new string('a', 63);

    [Fact]
    public void ANameOfExactly255Bytes_IsRead()
    {
        // 64 + 64 + 64 + 62 bytes of labels, and the ending zero: 255.
        var data = Name(Label63, Label63, Label63, new string('b', 61));
        Assert.Equal(255, data.Length);

        var offset = 0;
        var name = MdnsScanner.ReadDnsName(data, ref offset);

        Assert.Equal(string.Join(".", Label63, Label63, Label63, new string('b', 61)), name);
        Assert.Equal(255, offset);
    }

    [Fact]
    public void ANameOf256Bytes_IsNotAName_AndTheOffsetStillPassesIt()
    {
        var data = Name(Label63, Label63, Label63, new string('b', 62)).Concat(new byte[] { 9, 9 }).ToArray();

        var offset = 0;
        var name = MdnsScanner.ReadDnsName(data, ref offset);

        Assert.Null(name);
        Assert.Equal(256, offset);
    }

    [Fact]
    public void ARunOfLabelsThatPointsBackAtItself_IsNotAName_ReadDirectlyOrThroughAPointer()
    {
        // 200 one-letter labels, then a pointer back to the first of them: a name with no
        // end. A second name after it is only a pointer to that run.
        var bytes = new List<byte>();
        for (var i = 0; i < 200; i++) { bytes.Add(1); bytes.Add((byte)'a'); }
        bytes.AddRange(new byte[] { 0xC0, 0x00 });
        bytes.AddRange(new byte[] { 0xC0, 0x00 });
        var data = bytes.ToArray();

        var offset = 0;
        Assert.Null(MdnsScanner.ReadDnsName(data, ref offset));
        Assert.Equal(402, offset);

        Assert.Null(MdnsScanner.ReadDnsName(data, ref offset));
        Assert.Equal(404, offset);
    }

    [Fact]
    public void ARecordWhoseOwnerNameIsTooLong_IsPassedOver_AndTheRecordAfterItIsStillRead()
    {
        var tooLong = Name(Enumerable.Repeat("a", 130).ToArray());
        var packet = Response(
            Record(tooLong, 12, Name("Ghost", "_googlecast", "_tcp", "local")),
            Record(Name("_googlecast", "_tcp", "local"), 12, Name("Speaker", "_googlecast", "_tcp", "local")));

        using var scanner = new MdnsScanner();
        var found = scanner.ParseDnsResponse(packet, IPAddress.Parse("192.168.1.30"), new List<string> { "_googlecast._tcp" });

        var service = Assert.Single(found);
        Assert.Equal("Speaker", service.Name);
        Assert.Equal("192.168.1.30", service.IPAddress);
    }

    [Fact]
    public void ARecordWhoseTargetNameIsTooLong_IsPassedOver_AndTheRecordAfterItIsStillRead()
    {
        var tooLong = Name(Enumerable.Repeat("a", 130).ToArray());
        var packet = Response(
            Record(Name("_googlecast", "_tcp", "local"), 12, tooLong),
            Record(Name("_googlecast", "_tcp", "local"), 12, Name("Speaker", "_googlecast", "_tcp", "local")));

        using var scanner = new MdnsScanner();
        var found = scanner.ParseDnsResponse(packet, IPAddress.Parse("192.168.1.30"), new List<string> { "_googlecast._tcp" });

        var service = Assert.Single(found);
        Assert.Equal("Speaker", service.Name);
    }

    [Fact]
    public void APacketBuiltToMakeEveryNameEndless_IsParsedQuickly_AndOneLineSaysWhatWasSkipped()
    {
        // The first record carries, as data, 16,000 one-letter labels that end in a pointer
        // back to their own start. Every other record is named by a pointer to that run.
        const int runStart = 12 + 1 + 10;
        var run = new List<byte>();
        for (var i = 0; i < 16000; i++) { run.Add(1); run.Add((byte)'a'); }
        run.AddRange(new byte[] { (byte)(0xC0 | (runStart >> 8)), (byte)runStart });

        var pointerToRun = new byte[] { (byte)(0xC0 | (runStart >> 8)), (byte)runStart };
        var records = new List<byte[]> { Record(new byte[] { 0 }, 99, run.ToArray()) };
        for (var i = 0; i < 2700; i++) records.Add(Record(pointerToRun, 99, Array.Empty<byte>()));
        var packet = Response(records.ToArray());
        Assert.True(packet.Length <= 65507, "the packet has to fit one UDP datagram");

        var log = new List<string>();
        using var scanner = new MdnsScanner((level, message) => log.Add(message));

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var found = scanner.ParseDnsResponse(packet, IPAddress.Parse("192.168.1.30"), new List<string> { "_googlecast._tcp" });
        var again = scanner.ParseDnsResponse(packet, IPAddress.Parse("192.168.1.30"), new List<string> { "_googlecast._tcp" });
        clock.Stop();

        Assert.Empty(found);
        Assert.Empty(again);
        Assert.True(clock.ElapsedMilliseconds < 5000, $"parsing took {clock.ElapsedMilliseconds} ms");
        Assert.Contains("2700", Assert.Single(log));
    }
}
