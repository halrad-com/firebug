using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SsdpCore
{
    /// <summary>
    /// What this computer's own network interfaces say: its addresses, an interface's
    /// subnet mask, and whether the sender of a search is close enough to be answered.
    /// </summary>
    internal static class LocalNetwork
    {
        /// <summary>
        /// Every unicast address of every interface on this computer, loopback included,
        /// in the form <see cref="Normalize"/> gives. Throws what the interface
        /// enumeration throws; the caller decides what an unknown answer means.
        /// </summary>
        internal static HashSet<IPAddress> OwnAddresses()
        {
            var own = new HashSet<IPAddress>();
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (var unicast in ni.GetIPProperties().UnicastAddresses)
                {
                    own.Add(Normalize(unicast.Address));
                }
            }
            return own;
        }

        /// <summary>
        /// One form per address, so two spellings of the same address compare equal: an
        /// IPv4-mapped IPv6 address becomes the IPv4 address, and an IPv6 address loses its
        /// scope (the interface it was seen on).
        /// </summary>
        internal static IPAddress Normalize(IPAddress address)
        {
            if (address == null) return null;
            if (address.AddressFamily != AddressFamily.InterNetworkV6) return address;
            if (address.IsIPv4MappedToIPv6) return address.MapToIPv4();
            return address.ScopeId == 0 ? address : new IPAddress(address.GetAddressBytes());
        }

        /// <summary>
        /// The subnet mask of the interface that holds <paramref name="localAddress"/>.
        /// Null when the mask cannot be learned: no interface holds the address, the
        /// platform does not report masks, or the mask reported is empty.
        /// </summary>
        internal static IPAddress IPv4MaskOf(IPAddress localAddress)
        {
            if (localAddress == null || localAddress.AddressFamily != AddressFamily.InterNetwork) return null;

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (var unicast in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (!localAddress.Equals(unicast.Address)) continue;
                        var mask = unicast.IPv4Mask;
                        if (mask == null || mask.Equals(IPAddress.Any)) return null;
                        return mask;
                    }
                }
            }
            catch
            {
                // Reported as not learned; the caller answers without a subnet test.
            }
            return null;
        }

        /// <summary>
        /// Whether a search that arrived on the interface holding
        /// <paramref name="localAddress"/> gets an answer, judged by where it says it came
        /// from. It does when the source is loopback, an IPv6 link-local address, one of
        /// this computer's own addresses, or on the interface's subnet. With no mask
        /// (<paramref name="ipv4Mask"/> null) the subnet is unknown and every source is
        /// answered.
        /// </summary>
        internal static bool IsSearchSourceInScope(
            IPAddress source, IPAddress localAddress, IPAddress ipv4Mask, ICollection<IPAddress> ownAddresses)
        {
            source = Normalize(source);
            if (source == null) return false;

            if (IPAddress.IsLoopback(source)) return true;
            if (source.AddressFamily == AddressFamily.InterNetworkV6 && source.IsIPv6LinkLocal) return true;
            if (ownAddresses != null && ownAddresses.Contains(source)) return true;
            if (ipv4Mask == null) return true;

            if (source.AddressFamily != AddressFamily.InterNetwork) return false;
            if (localAddress == null || localAddress.AddressFamily != AddressFamily.InterNetwork) return false;

            var s = source.GetAddressBytes();
            var l = localAddress.GetAddressBytes();
            var m = ipv4Mask.GetAddressBytes();
            if (m.Length != 4) return true;
            for (int i = 0; i < 4; i++)
            {
                if ((s[i] & m[i]) != (l[i] & m[i])) return false;
            }
            return true;
        }
    }
}
