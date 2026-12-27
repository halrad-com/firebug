using System;
using System.IO;
using System.Net;
using System.Security;
using System.Xml;

namespace SsdpCore
{
    /// <summary>
    /// WS-Discovery SOAP message builders and parsers.
    /// All XML is string interpolation — these are fixed-structure templates.
    /// </summary>
    public static class WsdMessage
    {
        /// <summary>
        /// Build a Hello message (multicast announcement on startup).
        /// </summary>
        public static string BuildHello(string uuid, string xAddrs, long instanceId, long messageNumber)
        {
            var messageId = $"urn:uuid:{Guid.NewGuid()}";
            return $@"<?xml version=""1.0"" encoding=""utf-8""?>
<soap:Envelope xmlns:soap=""{WsdConstants.NsSoap}"" xmlns:wsa=""{WsdConstants.NsWsa}"" xmlns:wsd=""{WsdConstants.NsWsd}"" xmlns:wsdp=""{WsdConstants.NsWsdp}"">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>{WsdConstants.ActionHello}</wsa:Action>
    <wsa:MessageID>{messageId}</wsa:MessageID>
    <wsd:AppSequence InstanceId=""{instanceId}"" MessageNumber=""{messageNumber}"" />
  </soap:Header>
  <soap:Body>
    <wsd:Hello>
      <wsa:EndpointReference>
        <wsa:Address>urn:uuid:{uuid}</wsa:Address>
      </wsa:EndpointReference>
      <wsd:Types>wsdp:Device</wsd:Types>
      <wsd:XAddrs>{xAddrs}</wsd:XAddrs>
      <wsd:MetadataVersion>{WsdConstants.MetadataVersion}</wsd:MetadataVersion>
    </wsd:Hello>
  </soap:Body>
</soap:Envelope>";
        }

        /// <summary>
        /// Build a Bye message (multicast departure notice on shutdown).
        /// </summary>
        public static string BuildBye(string uuid, long instanceId, long messageNumber)
        {
            var messageId = $"urn:uuid:{Guid.NewGuid()}";
            return $@"<?xml version=""1.0"" encoding=""utf-8""?>
<soap:Envelope xmlns:soap=""{WsdConstants.NsSoap}"" xmlns:wsa=""{WsdConstants.NsWsa}"" xmlns:wsd=""{WsdConstants.NsWsd}"">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>{WsdConstants.ActionBye}</wsa:Action>
    <wsa:MessageID>{messageId}</wsa:MessageID>
    <wsd:AppSequence InstanceId=""{instanceId}"" MessageNumber=""{messageNumber}"" />
  </soap:Header>
  <soap:Body>
    <wsd:Bye>
      <wsa:EndpointReference>
        <wsa:Address>urn:uuid:{uuid}</wsa:Address>
      </wsa:EndpointReference>
    </wsd:Bye>
  </soap:Body>
</soap:Envelope>";
        }

        /// <summary>
        /// Build a ProbeMatch message (unicast reply to a Probe).
        /// </summary>
        public static string BuildProbeMatch(string uuid, string xAddrs, long instanceId, long messageNumber, string relatesToId)
        {
            var messageId = $"urn:uuid:{Guid.NewGuid()}";
            return $@"<?xml version=""1.0"" encoding=""utf-8""?>
<soap:Envelope xmlns:soap=""{WsdConstants.NsSoap}"" xmlns:wsa=""{WsdConstants.NsWsa}"" xmlns:wsd=""{WsdConstants.NsWsd}"" xmlns:wsdp=""{WsdConstants.NsWsdp}"">
  <soap:Header>
    <wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
    <wsa:Action>{WsdConstants.ActionProbeMatches}</wsa:Action>
    <wsa:MessageID>{messageId}</wsa:MessageID>
    <wsa:RelatesTo>{EscapeEchoedId(relatesToId)}</wsa:RelatesTo>
    <wsd:AppSequence InstanceId=""{instanceId}"" MessageNumber=""{messageNumber}"" />
  </soap:Header>
  <soap:Body>
    <wsd:ProbeMatches>
      <wsd:ProbeMatch>
        <wsa:EndpointReference>
          <wsa:Address>urn:uuid:{uuid}</wsa:Address>
        </wsa:EndpointReference>
        <wsd:Types>wsdp:Device</wsd:Types>
        <wsd:XAddrs>{xAddrs}</wsd:XAddrs>
        <wsd:MetadataVersion>{WsdConstants.MetadataVersion}</wsd:MetadataVersion>
      </wsd:ProbeMatch>
    </wsd:ProbeMatches>
  </soap:Body>
</soap:Envelope>";
        }

        /// <summary>
        /// Build a GetResponse message (HTTP metadata exchange response).
        /// This is what Windows requests after discovering the device via Probe/ProbeMatch.
        /// The PresentationUrl becomes the "Device webpage" link in Explorer.
        /// </summary>
        public static string BuildGetResponse(string relatesToId, string uuid, string friendlyName, string manufacturer, string modelName, string presentationUrl)
        {
            var messageId = $"urn:uuid:{Guid.NewGuid()}";
            return $@"<?xml version=""1.0"" encoding=""utf-8""?>
<soap:Envelope xmlns:soap=""{WsdConstants.NsSoap}"" xmlns:wsa=""{WsdConstants.NsWsa}"" xmlns:wsx=""{WsdConstants.NsWsx}"" xmlns:wsdp=""{WsdConstants.NsWsdp}"">
  <soap:Header>
    <wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
    <wsa:Action>{WsdConstants.ActionGetResponse}</wsa:Action>
    <wsa:MessageID>{messageId}</wsa:MessageID>
    <wsa:RelatesTo>{EscapeEchoedId(relatesToId)}</wsa:RelatesTo>
  </soap:Header>
  <soap:Body>
    <wsx:Metadata>
      <wsx:MetadataSection Dialect=""{WsdConstants.NsWsdp}/ThisDevice"">
        <wsdp:ThisDevice>
          <wsdp:FriendlyName>{friendlyName}</wsdp:FriendlyName>
          <wsdp:FirmwareVersion>0.5</wsdp:FirmwareVersion>
          <wsdp:SerialNumber>urn:uuid:{uuid}</wsdp:SerialNumber>
        </wsdp:ThisDevice>
      </wsx:MetadataSection>
      <wsx:MetadataSection Dialect=""{WsdConstants.NsWsdp}/ThisModel"">
        <wsdp:ThisModel>
          <wsdp:Manufacturer>{manufacturer}</wsdp:Manufacturer>
          <wsdp:ModelName>{modelName}</wsdp:ModelName>
          <wsdp:PresentationUrl>{presentationUrl}</wsdp:PresentationUrl>
        </wsdp:ThisModel>
      </wsx:MetadataSection>
      <wsx:MetadataSection Dialect=""{WsdConstants.NsWsdp}/Relationship"">
        <wsdp:Relationship Type=""{WsdConstants.NsWsdp}/host"">
          <wsdp:Host>
            <wsa:EndpointReference>
              <wsa:Address>urn:uuid:{uuid}</wsa:Address>
            </wsa:EndpointReference>
            <wsdp:Types>wsdp:Device</wsdp:Types>
          </wsdp:Host>
        </wsdp:Relationship>
      </wsx:MetadataSection>
    </wsx:Metadata>
  </soap:Body>
</soap:Envelope>";
        }

        /// <summary>
        /// Check if an incoming UDP message is a WS-Discovery Probe: the text of its first
        /// Action element, whatever prefix the sender gave the element, is exactly the Probe
        /// action. A message that only contains the Probe action text somewhere, such as a
        /// ProbeMatches (whose action begins with it), is not a Probe.
        /// </summary>
        public static bool IsProbe(string message)
        {
            // The text test comes first so that a datagram with no Probe action in it at
            // all never reaches the XML reader.
            if (string.IsNullOrEmpty(message) || !message.Contains(WsdConstants.ActionProbe))
                return false;

            // The reader stops at the Action element, so only the part of the message in
            // front of it has to be well formed. A document type declaration is refused.
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            try
            {
                using (var reader = XmlReader.Create(new StringReader(message.TrimStart('\uFEFF', ' ', '\t', '\r', '\n')), settings))
                {
                    while (reader.Read())
                    {
                        if (reader.NodeType != XmlNodeType.Element || reader.LocalName != "Action") continue;
                        var action = reader.ReadElementContentAsString();
                        return string.Equals(action.Trim(), WsdConstants.ActionProbe, StringComparison.Ordinal);
                    }
                }
            }
            catch (XmlException)
            {
                // Not XML up to an Action element: not a Probe.
            }
            return false;
        }

        /// <summary>
        /// Check if an incoming HTTP message is a WS-Transfer Get request.
        /// </summary>
        public static bool IsGetRequest(string message)
        {
            return !string.IsNullOrEmpty(message) && message.Contains(WsdConstants.ActionGet);
        }

        /// <summary>
        /// Extract wsa:MessageID from a SOAP message for use in RelatesTo.
        /// </summary>
        public static string ParseMessageId(string message)
        {
            if (string.IsNullOrEmpty(message)) return null;

            // Look for <wsa:MessageID>...</wsa:MessageID>
            const string startTag = "<wsa:MessageID>";
            const string endTag = "</wsa:MessageID>";

            var start = message.IndexOf(startTag, StringComparison.Ordinal);
            if (start < 0) return null;

            start += startTag.Length;
            var end = message.IndexOf(endTag, start, StringComparison.Ordinal);
            if (end < 0) return null;

            return message.Substring(start, end - start).Trim();
        }

        // The MessageID a reply echoes is whatever the sender put between the tags, taken
        // as raw text by ParseMessageId. Decoding it and escaping it again leaves an ID
        // that was valid XML text exactly as it was sent, and turns any markup in it into
        // text, so the sender cannot add elements to the reply.
        private static string EscapeEchoedId(string id)
        {
            return string.IsNullOrEmpty(id) ? id : SecurityElement.Escape(WebUtility.HtmlDecode(id));
        }
    }
}
