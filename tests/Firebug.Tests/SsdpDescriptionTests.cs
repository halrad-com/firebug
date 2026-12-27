using System.Net;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// Which description URLs <see cref="SsdpDescription"/> will fetch when the consumer has
/// named ports on this computer that must not be reached. The HTTP side is a handler that
/// answers from a table, and this computer's own addresses are passed in, so nothing here
/// opens a socket or reads the real interfaces.
/// </summary>
public class SsdpDescriptionTests
{
    private const string Description =
        "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>" +
        "<friendlyName>Den Speaker</friendlyName><manufacturer>Maker</manufacturer><modelName>Model 1</modelName>" +
        "</device></root>";

    // This computer, for these tests: one IPv4 address and one IPv6 address.
    private static readonly IPAddress[] Own = { IPAddress.Parse("192.168.1.20"), IPAddress.Parse("fd00::20") };
    private static readonly int[] HubPort = { 8080 };

    /// <summary>Answers each URL from a table and records what was asked for; an unknown URL is a 404.</summary>
    private sealed class TableHandler : HttpMessageHandler
    {
        private readonly Dictionary<string, Func<HttpResponseMessage>> _answers = new();
        public List<string> Requests { get; } = new();

        public TableHandler Describes(string url)
        {
            _answers[url] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Description) };
            return this;
        }

        public TableHandler Redirects(string url, string to)
        {
            _answers[url] = () =>
            {
                var response = new HttpResponseMessage(HttpStatusCode.Found);
                response.Headers.Location = new Uri(to, UriKind.RelativeOrAbsolute);
                return response;
            };
            return this;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.AbsoluteUri;
            lock (Requests) Requests.Add(url);
            return Task.FromResult(_answers.TryGetValue(url, out var answer)
                ? answer()
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class Fetch
    {
        public bool Fetched;
        public SsdpDevice Device = new SsdpDevice();
        public List<string> Log = new();
        public int OwnAddressReads;
    }

    private static async Task<Fetch> FetchAsync(
        TableHandler handler,
        string location,
        IEnumerable<int>? refusedPorts,
        Func<ICollection<IPAddress>>? readOwnAddresses = null)
    {
        var result = new Fetch { Device = new SsdpDevice { Location = location } };
        using var http = new HttpClient(handler, disposeHandler: false);
        result.Fetched = await SsdpDescription.FetchCoreAsync(
            result.Device,
            SsdpDescription.DefaultTimeoutMs,
            CancellationToken.None,
            (level, message) => result.Log.Add(message),
            http,
            refusedPorts == null ? null! : new HashSet<int>(refusedPorts),
            () =>
            {
                result.OwnAddressReads++;
                return readOwnAddresses != null ? readOwnAddresses() : Own;
            });
        return result;
    }

    [Fact]
    public async Task ThisComputersAddress_OnANamedPort_IsRefused_AndNothingIsRequested()
    {
        var handler = new TableHandler().Describes("http://192.168.1.20:8080/library/cuetest?album=a&count=10");

        var fetch = await FetchAsync(handler, "http://192.168.1.20:8080/library/cuetest?album=a&count=10", HubPort);

        Assert.False(fetch.Fetched);
        Assert.Empty(handler.Requests);
        Assert.Contains(fetch.Log, line => line.Contains("this computer's own address") && line.Contains("8080"));
    }

    [Fact]
    public async Task ThisComputersAddress_OnAnotherPort_IsFetched_SoADeviceOnTheSameComputerKeepsItsName()
    {
        var handler = new TableHandler().Describes("http://192.168.1.20:2869/upnphost/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.20:2869/upnphost/description.xml", HubPort);

        Assert.True(fetch.Fetched);
        Assert.Equal("Den Speaker", fetch.Device.FriendlyName);
        Assert.Equal("Maker", fetch.Device.Manufacturer);
    }

    [Fact]
    public async Task AnotherDevicesAddress_OnANamedPort_IsFetched()
    {
        var handler = new TableHandler().Describes("http://192.168.1.50:8080/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.50:8080/description.xml", HubPort);

        Assert.True(fetch.Fetched);
        Assert.Equal("Den Speaker", fetch.Device.FriendlyName);
    }

    [Fact]
    public async Task ARedirect_ToThisComputersAddressOnANamedPort_IsRefused_AndTheTargetIsNotRequested()
    {
        var handler = new TableHandler()
            .Redirects("http://192.168.1.50/description.xml", "http://192.168.1.20:8080/library/cuetest?album=a&count=10")
            .Describes("http://192.168.1.20:8080/library/cuetest?album=a&count=10");

        var fetch = await FetchAsync(handler, "http://192.168.1.50/description.xml", HubPort);

        Assert.False(fetch.Fetched);
        Assert.Equal(new[] { "http://192.168.1.50/description.xml" }, handler.Requests);
        Assert.Contains(fetch.Log, line => line.Contains("redirect") && line.Contains("this computer's own address"));
    }

    [Fact]
    public async Task ARedirect_ToThisComputersAddressOnAnotherPort_IsFollowed()
    {
        var handler = new TableHandler()
            .Redirects("http://192.168.1.50/description.xml", "http://192.168.1.20:2869/description.xml")
            .Describes("http://192.168.1.20:2869/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.50/description.xml", HubPort);

        Assert.True(fetch.Fetched);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Theory]
    [InlineData("http://[::ffff:192.168.1.20]:8080/description.xml")]   // the IPv4 address, written as IPv6
    [InlineData("http://[fd00::20]:8080/description.xml")]              // the IPv6 address
    [InlineData("https://192.168.1.20:8080/description.xml")]           // another scheme, the same port
    public async Task AnotherSpellingOfThisComputersAddress_OnANamedPort_IsRefused(string location)
    {
        var handler = new TableHandler();

        var fetch = await FetchAsync(handler, location, HubPort);

        Assert.False(fetch.Fetched);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task APortNamedWithoutBeingWritten_IsStillThatPort()
    {
        // http with no port is port 80.
        var handler = new TableHandler();

        var fetch = await FetchAsync(handler, "http://192.168.1.20/description.xml", new[] { 80 });

        Assert.False(fetch.Fetched);
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData(false)]   // no ports ever named
    [InlineData(true)]    // ports named, then cleared
    public async Task WithNoPortsNamed_ThisComputersAddressIsFetchedOnAnyPort_AndItsAddressesAreNotRead(bool emptySet)
    {
        var handler = new TableHandler().Describes("http://192.168.1.20:8080/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.20:8080/description.xml", emptySet ? Array.Empty<int>() : null);

        Assert.True(fetch.Fetched);
        Assert.Equal("Den Speaker", fetch.Device.FriendlyName);
        Assert.Equal(0, fetch.OwnAddressReads);
    }

    [Fact]
    public async Task WhenThisComputersAddressesCannotBeRead_AnyAddressOnANamedPortIsRefused_AndTheLogSaysWhy()
    {
        var handler = new TableHandler().Describes("http://192.168.1.50:8080/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.50:8080/description.xml", HubPort,
            () => throw new System.Net.NetworkInformation.NetworkInformationException());

        Assert.False(fetch.Fetched);
        Assert.Empty(handler.Requests);
        Assert.Contains(fetch.Log, line => line.Contains("8080") && line.Contains("could not be read"));
    }

    [Fact]
    public async Task WhenThisComputersAddressesCannotBeRead_AnotherPortIsStillFetched()
    {
        var handler = new TableHandler().Describes("http://192.168.1.50:49152/description.xml");

        var fetch = await FetchAsync(handler, "http://192.168.1.50:49152/description.xml", HubPort,
            () => throw new System.Net.NetworkInformation.NetworkInformationException());

        Assert.True(fetch.Fetched);
    }

    [Fact]
    public async Task ThisComputersAddressesAreReadOncePerFetch_HoweverManyRedirectsItFollows()
    {
        var handler = new TableHandler()
            .Redirects("http://192.168.1.50/a", "http://192.168.1.50/b")
            .Redirects("http://192.168.1.50/b", "/c")
            .Describes("http://192.168.1.50/c");

        var first = await FetchAsync(handler, "http://192.168.1.50/a", HubPort);
        var second = await FetchAsync(handler, "http://192.168.1.50/a", HubPort);

        Assert.True(first.Fetched);
        Assert.Equal(1, first.OwnAddressReads);
        Assert.True(second.Fetched);
        Assert.Equal(1, second.OwnAddressReads);
    }

    [Fact]
    public async Task TheExistingRules_StillRefuseWhatTheyRefused()
    {
        var handler = new TableHandler();

        Assert.False((await FetchAsync(handler, "http://127.0.0.1:8080/description.xml", null)).Fetched);
        Assert.False((await FetchAsync(handler, "http://203.0.113.7/description.xml", null)).Fetched);
        Assert.False((await FetchAsync(handler, "http://speaker.local/description.xml", null)).Fetched);
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("http://192.168.1.20:8080/x", true, false)]           // own address, named port
    [InlineData("http://192.168.1.20:8081/x", true, true)]            // own address, another port
    [InlineData("http://192.168.1.21:8080/x", true, true)]            // another address, named port
    [InlineData("http://[::ffff:192.168.1.20]:8080/x", true, false)]  // own address written as IPv6
    [InlineData("http://192.168.1.20:8080/x", false, false)]          // addresses unknown, named port
    [InlineData("http://192.168.1.21:8080/x", false, false)]          // addresses unknown, named port, any host
    [InlineData("http://192.168.1.20:8081/x", false, true)]           // addresses unknown, another port
    public void TheRule_ByItself(string location, bool ownAddressesKnown, bool accepted)
    {
        var result = SsdpDescription.IsLanScopedLocation(
            location, new HashSet<int> { 8080 }, ownAddressesKnown ? Own : null!, out var uri, out var refusal);

        Assert.Equal(accepted, result);
        Assert.Equal(accepted, uri != null);
        Assert.Equal(accepted, refusal == null);
    }

    [Fact]
    public void NamingPorts_ReplacesTheOnesNamedBefore_AndNullOrEmptyClearsThem()
    {
        var before = SsdpDescription.RefusedOwnPorts.ToArray();
        try
        {
            SsdpDescription.RefuseOwnAddressOnPorts(new[] { 8080, 8443, 8080 });
            Assert.Equal(new[] { 8080, 8443 }, SsdpDescription.RefusedOwnPorts.OrderBy(p => p));

            SsdpDescription.RefuseOwnAddressOnPorts(new[] { 9000 });
            Assert.Equal(new[] { 9000 }, SsdpDescription.RefusedOwnPorts);

            SsdpDescription.RefuseOwnAddressOnPorts(null!);
            Assert.Empty(SsdpDescription.RefusedOwnPorts);

            SsdpDescription.RefuseOwnAddressOnPorts(new[] { 9000 });
            SsdpDescription.RefuseOwnAddressOnPorts(Array.Empty<int>());
            Assert.Empty(SsdpDescription.RefusedOwnPorts);
        }
        finally
        {
            SsdpDescription.RefuseOwnAddressOnPorts(before);
        }
    }
}
