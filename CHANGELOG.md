# Changelog for xarxa

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- next-header -->

## 0.15.0 - 2026-12-03

This is the first _xarxa_ release. However, since I see it as the spiritual successor of _smoltcp_, this changelog lists the changes since smoltcp 0.14.0.

### New API

The public API has been significantly changed, as needed by all the new features.

- The main struct is now `Stack` instead of `Interface`.
- The stack now owns everything: the driver, the interfaces, the sockets. There's no separate `SocketSet` or `Device` to keep around and pass on each call. Fewer lifetimes.
- Socket handles are now typed, e.g. `TcpHandle` instead of `SocketHandle`, so no runtime downcast is needed anymore.
- The stack now works with owned buffers `Buf`, allocated from a `Pool`. UDP and raw sockets allow sending/receiving owned buffers, allowing zero-copy.
- The driver trait has been improved:
  - It's now a separate `xarxa-driver` crate that will be kept stable, so implementations work with newer `xarxa` versions without having to update.
  - It works on owned `Buf`s instead of lending its buffers to the network stack.
  - It reports the hardware address and link up/down state, allowing for better integration.
  - It is now `dyn`-compatible.
- The DHCPv4 client is now built into the interface, instead of being its own socket type `Dhcpv4Socket`.
- The DNS client now works on top of `UdpSocket`, instead of being its own socket type `DnsSocket`.
- There is no `IcmpSocket` anymore, ICMP errors are instead delivered to the TCP/UDP socket that caused them.
- Listening for TCP connections is a separate socket type, `TcpListener`, with an accept queue.
- Names now follow `std`: `IpAddr`, `Ipv4Addr`, `Ipv6Addr`, `SocketAddr` (was `IpEndpoint`), `ListenSocketAddr` (was `IpListenEndpoint`), getters without `get_`.
- IP address and CIDR types implement `FromStr`
- IP address and CIDR types impl the `serde` traits.

### Multiple interfaces

A stack drives any number of interfaces, of any mix of mediums, added and removed at run time.

- Add and remove interfaces with `Stack::add_iface`, `Stack::add_iface_borrowed` and `Stack::remove_iface`. Each has its own addresses, DHCPv4 client and server, SLAAC and multicast groups.
- The route table picks the egress interface.
- Sockets can be bound to one interface, like Linux's `SO_BINDTODEVICE`.

### New features

- DHCPv4 server
- TCP listeners with an accept queue.
- ICMP errors are delivered to the UDP or TCP socket whose packet caused them.
- Raw Ethernet sockets, which send and receive whole Ethernet frames.
- Proper loopback support, both to loopback addresses and the stack's own addresses.
- End-to-end hardware timestamps on receive and transmit, for protocols like PTP.
- Send a hostname to the DHCP server, set with `Stack::set_hostname`.
- Read any option of a DHCP lease by its number.
- The driver reports the link state. DHCP and SLAAC start over when the link comes up, and multicast memberships are reported again.
- Multicast filtering support in the driver: the stack tells the driver the list of which multicast hardware addresses to receive.
- Access to the neighbor cache: `Stack::neighbor_cache` and `Stack::neighbor_cache_mut`, to look up, add and remove entries.
- The IPv6 link-local address is derived from the hardware address and assigned automatically.
- Log every packet sent and received, decoded. This replaces `wire::PrettyPrinter`.

### Removed

These smoltcp features have no equivalent yet:

- `any_ip`.
- IPv6 fragmentation and reassembly.
- TCP segmentation offload.
- Withholding TCP SYN|ACK.

### Changes

IP:

- Fixed many cases where smoltcp would send packets to/from invalid addresses (127.0.0.0/8, `::1`, 0.0.0.0/8, 240.0.0.0/4, interface-local ff01::/16, reserved multicast ff00::/16). Previously such packets did go out on the wire. They now fail with `Unaddressable` as appropriate.
- Fix sending to our own addresses. Previously it would cause broken behavior (like trying to resolve our own address with ARP or NDISC every second, and clogging the socket's transmit queue). They now fail with `Unaddressable`, or are delivered locally if the `loopback` feature is enabled.
- Drop incoming packets from a loopback address (127.0.0.0/8, `::1`), from 0.0.0.0/8 or 240.0.0.0/4, from one of the stack's own addresses or from a subnet broadcast address. Previously they were delivered to sockets and answered with echo replies and ICMP errors with invalid source addresses.
- Drop incoming IPv6 packets addressed to `::1`. They were accepted on any interface, and answered from `::1` on the wire.
- Don't send ICMP errors in reply to packets that came in a link-layer broadcast or multicast frame.
- Refuse setting invalid IP addreses on interfaces (subnet network and broadcast, loopback, unspecified).
- Return errors instead of panicking when setting an invalid IP or hardware address on an interface, or a hardware address of the wrong medium.
- Remove expired routes from the route table. They were skipped but kept, so the table could fill up with dead routes.
- Fix `::1` or an address outside 2000::/3 (such as NAT64's 64:ff9b::/96) being chosen as the source address over a global address.
- Treat all of fe80::/10 as IPv6 link-local, not only fe80::/64.

ARP and NDISC:

- Hold a packet sent to a neighbor that is being resolved, and send it once the neighbor is resolved. Before, the first packet to a new neighbor was dropped, so the first ping from a new host got no reply.
- A neighbor that is never resolved no longer clogs socket transmit queues. The held packet is dropped after 3 s, and with `icmp-errors` the socket is told the host is unreachable.
- Fix a neighbor that doesn't answer keeping the stack from resolving all other neighbors. Solicitations are rate-limited per neighbor instead of for the whole cache.
- Update a neighbor's hardware address from any ARP packet it sends, so gratuitous ARP and MAC address changes are picked up instantly instead of after the entry expires.
- Fix an NS, NA or RA being dropped whole when it carries a Prefix Information or Redirected Header option shorter than its minimum. Options the message doesn't use are skipped.
- Fix an NS or NA being dropped whole when its link-layer address option holds an IEEE 802.15.4 short address. The option is ignored.

TCP:

As usual, this release fixes _many_ TCP data corruption, panics and stalls.

- Fix a panic when a SYN from the peer arrives while the socket's own SYN is still held back, for example waiting for ARP, and when the receive buffer has a size of zero.
- Fix a peer being able to send past the free space of a receive buffer larger than 64 KiB, which panicked the stack or delivered stale bytes to the application.
- Fix data sent within the window of an earlier ACK being dropped when window scaling rounds the window down (receive buffers larger than 64 KiB).
- Add receiver silly window syndrome avoidance: the advertised window grows by at least min(buffer size / 2, MSS) at a time. Reading one byte from a full buffer advertised a one-byte window.
- Fix a FIN at the end of a segment cut off at the edge of the receive window being taken: the stream was reported as ended cleanly after truncated data, and data never received was ACKed.
- Fix a FIN that arrives out of order being forgotten, so the connection only closed when the peer sent its FIN again.
- Fix data the peer sent past its FIN being delivered after `recv` reported the end of the stream.
- Fix a FIN sent along with a retransmission of data already received being ignored, which delayed the close until the peer sent the FIN again.
- Fix the ACK to a retransmitted FIN being limited to one per second.
- Fix a FIN from the peer counting as a duplicate ACK, which could trigger a needless fast retransmit.
- Fix an ACK of data that was never sent being taken, which removed the unsent data from the transmit buffer.
- Fix a connection where both ends hit their retransmission timeout at once hanging forever (with `tcp-reno` or `tcp-cubic`): the ACKs sent after the timeout carried an old sequence number, and the peer dropped them. The RST of `abort` after a timeout was dropped by the peer for the same reason.
- Fix both ends of a connection staying stuck with their windows open when they send zero-window probes at the same time. Zero-window probes no longer carry a byte of data.
- Fix data in flight never being sent again when the peer's window drops to zero and opens again, which stalled the connection forever.
- Fix a FIN never being sent again when it was the only thing in flight and a fast retransmit was triggered.
- Fix zero-window probes going on after everything was ACKed, which kept keep-alives from being sent.
- Fix a reordered older segment from the peer bringing back a stale send window.
- Fix `TcpSocket::close` on a connection in SYN-RECEIVED: the SYN|ACK was not sent again and the peer never got a FIN, or the peer could never connect.
- Fix received data that the application had not read yet being thrown away when TIME-WAIT ends. `recv` returned `InvalidState` instead of the data and then `Finished`.
- Fix `TcpSocket::connect` and `TcpSocket::accept` on a socket in TIME-WAIT ending TIME-WAIT at once, even for the same remote endpoint. They now fail with `InvalidState` until TIME-WAIT is over.
- Fix the RST of `TcpSocket::abort` never being sent if the socket was reused before the next poll. `TcpSocket::connect` and `TcpSocket::accept` now fail with `InvalidState` until it is sent.
- Change `TcpSocket::is_open` to return `true` in TIME-WAIT and while the RST of an abort is waiting to be sent, so a socket that isn't open sends nothing.
- Add `TcpSocket::close_reason`, which tells a graceful close from an RST, a timeout, an abort and an ICMP error. Once the peer's FIN was in, an RST looked like a graceful close.
- Fix an immediate ACK (for data out of order or data that fills a hole) never being sent again if it couldn't be sent, which made the peer wait for its retransmission timeout.
- Send immediate ACKs with the socket's hop limit and out of the interface it is bound to. They always used a hop limit of 64.
- Send the timestamp option on every ACK of a connection that uses timestamps. Immediate ACKs to a segment without one had none.
- Drop segments addressed to a broadcast or multicast address. One such SYN closed a listening socket, and the RST sent in reply had the broadcast or multicast address as its source.
- `TcpSocket::connect` refuses broadcast and multicast remote addresses. It sent the SYN to the whole link, again at every retransmission timeout.
- Fix the timeout set with `TcpSocket::set_timeout` closing idle connections that had nothing to send.
- Take the data of a segment whose ACK is old by less than a window instead of dropping the segment, which makes links that reorder packets faster.
- Accept an RST one below the expected sequence number after the peer's FIN, like Linux. When the FINs of both ends crossed, the connection stayed open until the FIN was sent again.
- Change the minimum retransmission timeout from 1 s to 200 ms, like Linux.
- TCP timestamps are generated by the stack, with a random offset per connection, in place of `TcpSocket::set_tsval_generator`.
- Send up to three SACK blocks on ACKs, following RFC 2018.
- Answer a SYN on a synchronized connection with a challenge ACK (RFC 5961). It was dropped silently.
- Fix a socket aborted while its peer's address can't be resolved trying to send its RST every second, forever.
- Refuse connecting with the same local and remote address and port as another socket (`InUse`). Both connections matched the same incoming segments.
- Fix a fast retransmit that couldn't be sent right away being dropped instead of retried.
- Send an immediate duplicate ACK for out-of-order data that is dropped because the receive buffer has too many holes. No ACK was sent, so the sender waited for its retransmission timeout.
- Send full-size segments when the data wraps around the end of the transmit buffer. It was split in two smaller segments.
- Wait one retransmission timeout before the first zero-window probe, as RFC 9293 asks. It went out as soon as data was queued.
- Count the timeout set with `TcpSocket::set_timeout` from when it is set, not from the last packet received, which could end a connection right away.
- Fix a socket reused for a new connection keeping state from the previous one (the duplicate ACK count, a pending fast retransmit, the peer's last timestamp), which could trigger a needless fast retransmit.

UDP:

- Support all the binding modes Linux has, including connected sockets that only send to and receive from one remote endpoint. A packet goes to the socket with the most specific matching binding.
- Binding to local port 0 picks a free ephemeral port, at random.
- Fix a socket bound to a specific local address also receiving the broadcast and multicast packets sent to its port.
- Refuse binding with the same local and remote address and port as another socket (`InUse`). Before, both binds succeeded, and only one of the sockets got the packets.
- Fix `can_recv` returning `true` with nothing to receive.

Raw sockets:

- Added support for Ethernet mode (sends and receives whole ethernet frames, not just IP packets)
- IP raw sockets send and receive the IP header as is. ECN, options and other fields were lost because the header was parsed and emitted again.
- Fix `can_recv` returning `true` with nothing to receive.

Fragmentation and reassembly:

- Fix one fragment blocking the reassembly of every other fragmented packet, IPv4 or 6LoWPAN, for 60 s: a 6LoWPAN fragment that failed to decompress, a late duplicate of a fragment of a completed packet, an IPv4 fragment not addressed to us, or any packet that never completes. Fragments are checked before they take a reassembly slot, a slot is freed when its packet can't complete, and a new packet takes the oldest slot when all are in use.
- Fix overlapping 6LoWPAN fragments being merged. The reassembly starts over, and fragments past the datagram size are refused.
- Keep the packet's `PacketMeta` on the first fragment of a fragmented IPv4 packet. Its `id` never reached the driver.

IEEE 802.15.4:

- Drop frames addressed to another node. Before, they were unnecessarily decompressed and reassembled.

Multicast:

- Fix MLD Maximum Response Codes of 32768 and above being read as a plain number of milliseconds.
- Fix an IGMP join made while the interface has no IPv4 address being marked as joined and never reported. It is reported once the interface has an address.

SLAAC:

- Use every Prefix Information option of a router advertisement, not only the first one.
- Fix the default route from router advertisements not being installed when the route table already holds an IPv4 route.

wire:

- Fix `NdiscOption::check_len` accepting a Length of 0, after which `data()` and `link_layer_addr()` panicked.
- Fix `Icmpv6Packet::check_len` refusing ICMPv6 messages of unknown type, so errors of an unknown type never reached the stack, and refusing 24-byte MLDv1 queries.
