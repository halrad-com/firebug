using System.Xml.Linq;
using SsdpCore;

namespace Firebug.Tests;

/// <summary>
/// What <see cref="WsdMessage"/> takes for a Probe, and what it writes back when it echoes
/// the sender's MessageID. Pure string work; no socket.
/// </summary>
public class WsdMessageTests
{
    private static readonly XNamespace Wsa = WsdConstants.NsWsa;

    private static string Envelope(string actionElement, string messageId = "urn:uuid:11111111-2222-3333-4444-555555555555") =>
        $@"<?xml version=""1.0"" encoding=""utf-8""?>
<soap:Envelope xmlns:soap=""{WsdConstants.NsSoap}"" xmlns:wsa=""{WsdConstants.NsWsa}"" xmlns:wsd=""{WsdConstants.NsWsd}"">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    {actionElement}
    <wsa:MessageID>{messageId}</wsa:MessageID>
  </soap:Header>
  <soap:Body><wsd:Probe /></soap:Body>
</soap:Envelope>";

    [Fact]
    public void AProbe_IsAProbe()
    {
        Assert.True(WsdMessage.IsProbe(Envelope($"<wsa:Action>{WsdConstants.ActionProbe}</wsa:Action>")));
    }

    [Fact]
    public void AProbe_WithAnotherPrefixAnAttributeAndPadding_IsStillAProbe()
    {
        var message = $@"<s:Envelope xmlns:s=""{WsdConstants.NsSoap}"" xmlns:a=""{WsdConstants.NsWsa}"">
  <s:Header>
    <a:Action s:mustUnderstand=""1"">
      {WsdConstants.ActionProbe}
    </a:Action>
    <a:MessageID>urn:uuid:1</a:MessageID>
  </s:Header>
  <s:Body />
</s:Envelope>";

        Assert.True(WsdMessage.IsProbe(message));
    }

    [Fact]
    public void AProbe_BehindAByteOrderMark_IsStillAProbe()
    {
        Assert.True(WsdMessage.IsProbe("\uFEFF" + Envelope($"<wsa:Action>{WsdConstants.ActionProbe}</wsa:Action>")));
    }

    [Fact]
    public void TheAnswerToAProbe_IsNotAProbe()
    {
        // The ProbeMatches action starts with the Probe action, so a test for the text
        // alone takes one responder's answer for a question and answers it.
        var probeMatch = WsdMessage.BuildProbeMatch("device-1", "http://192.168.1.20:8080/wsd", 1, 1, "urn:uuid:1");

        Assert.Contains(WsdConstants.ActionProbe, probeMatch);
        Assert.False(WsdMessage.IsProbe(probeMatch));
    }

    [Theory]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches")]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe/extra")]
    [InlineData("x http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe")]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello")]
    public void AnActionThatIsNotExactlyTheProbeAction_IsNotAProbe(string action)
    {
        Assert.False(WsdMessage.IsProbe(Envelope($"<wsa:Action>{action}</wsa:Action>")));
    }

    [Fact]
    public void TheProbeActionOutsideTheActionElement_IsNotAProbe()
    {
        var message = Envelope(
            $"<wsa:Action>{WsdConstants.ActionHello}</wsa:Action><wsa:ReplyTo>{WsdConstants.ActionProbe}</wsa:ReplyTo>");

        Assert.False(WsdMessage.IsProbe(message));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe")]
    [InlineData("<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe")]
    public void TextThatIsNotAMessage_IsNotAProbe(string? message)
    {
        Assert.False(WsdMessage.IsProbe(message!));
    }

    [Fact]
    public void AMessageIdThatCarriesMarkup_IsEchoedAsText_InAProbeMatch()
    {
        var id = "x</wsa:RelatesTo><any/><wsa:RelatesTo>y";

        var xml = WsdMessage.BuildProbeMatch("device-1", "http://192.168.1.20:8080/wsd", 1, 1, id);

        Assert.DoesNotContain("<any/>", xml);
        var relatesTo = Assert.Single(XDocument.Parse(xml).Descendants(Wsa + "RelatesTo"));
        Assert.Equal(id, relatesTo.Value);
        Assert.False(relatesTo.HasElements);
    }

    [Fact]
    public void AMessageIdThatCarriesMarkup_IsEchoedAsText_InAGetResponse()
    {
        var id = "x</wsa:RelatesTo><any/><wsa:RelatesTo>y";

        var xml = WsdMessage.BuildGetResponse(id, "device-1", "Hub", "Maker", "Model", "http://192.168.1.20:8080/");

        Assert.DoesNotContain("<any/>", xml);
        var relatesTo = Assert.Single(XDocument.Parse(xml).Descendants(Wsa + "RelatesTo"));
        Assert.Equal(id, relatesTo.Value);
        Assert.False(relatesTo.HasElements);
    }

    [Theory]
    [InlineData("urn:uuid:11111111-2222-3333-4444-555555555555")]
    [InlineData("http://example.invalid/id?a=1&amp;b=2")]
    public void AnOrdinaryMessageId_IsEchoedAsItWasSent(string idAsSent)
    {
        var id = WsdMessage.ParseMessageId(Envelope($"<wsa:Action>{WsdConstants.ActionProbe}</wsa:Action>", idAsSent));

        var xml = WsdMessage.BuildProbeMatch("device-1", "http://192.168.1.20:8080/wsd", 1, 1, id);

        Assert.Contains($"<wsa:RelatesTo>{idAsSent}</wsa:RelatesTo>", xml);
    }
}
