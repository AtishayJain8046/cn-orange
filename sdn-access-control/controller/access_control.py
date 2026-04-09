"""
SDN Access Control Controller - POX
====================================
Implements whitelist-based access control using OpenFlow.
Only authorized host pairs can communicate; all others are blocked.

Controller handles:
  - packet_in events
  - match+action flow rule installation
  - allow/deny logic based on IP whitelist

Design: Block rules are installed proactively at switch connect time
for all known host IPs. Allow rules are installed reactively on first
packet_in for whitelisted pairs (once MAC→port is learned via ARP).
"""

from pox.core import core
from pox.lib.util import dpid_to_str
import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import IPAddr, EthAddr
from pox.lib.packet import ethernet, ipv4, arp

log = core.getLogger()

# ─── Policy Configuration ────────────────────────────────────────────────────
WHITELIST_PAIRS = [
    ("10.0.0.1", "10.0.0.2"),   # h1 <-> h2  ALLOWED
    ("10.0.0.1", "10.0.0.3"),   # h1 <-> h3  ALLOWED
    # h2 <-> h3 is intentionally NOT listed → BLOCKED
]

# All known host IPs in the network
ALL_HOSTS = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]

IDLE_TIMEOUT  = 30
HARD_TIMEOUT  = 120
BLOCK_TIMEOUT = 300

PRIORITY_ALLOW   = 300
PRIORITY_BLOCK   = 200
PRIORITY_DEFAULT = 1
# ─────────────────────────────────────────────────────────────────────────────


def build_whitelist(pairs):
    allowed = set()
    for src, dst in pairs:
        allowed.add(frozenset([src, dst]))
    return allowed


ALLOWED_PAIRS = build_whitelist(WHITELIST_PAIRS)


def is_allowed(src_ip, dst_ip):
    return frozenset([str(src_ip), str(dst_ip)]) in ALLOWED_PAIRS


class AccessControlSwitch(object):
    """
    Per-switch instance that manages the MAC learning table and
    installs OpenFlow rules according to the access-control policy.
    """

    def __init__(self, connection):
        self.connection = connection
        self.dpid = connection.dpid
        # MAC → port learning table
        self.mac_to_port = {}

        # Listen for PacketIn events on this switch
        connection.addListeners(self)
        log.info("AccessControlSwitch up on dpid=%s", dpid_to_str(self.dpid))

        # Install table-miss first (lowest priority)
        self._install_table_miss()
        # Proactively install block rules for all non-whitelisted pairs
        # so traffic is dropped immediately without hitting the controller
        self._install_proactive_block_rules()

    # ── Flow helpers ──────────────────────────────────────────────────────────

    def _install_table_miss(self):
        """Send unmatched packets to controller (OpenFlow table-miss)."""
        msg = of.ofp_flow_mod()
        msg.priority = PRIORITY_DEFAULT
        msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
        self.connection.send(msg)

    def _install_proactive_block_rules(self):
        """
        At switch connect time, install DROP rules for every host pair
        that is NOT in the whitelist. This ensures blocked traffic is
        dropped at line rate without ever reaching the controller.
        """
        hosts = ALL_HOSTS
        for i, src in enumerate(hosts):
            for dst in hosts[i+1:]:
                if not is_allowed(src, dst):
                    for s, d in [(src, dst), (dst, src)]:
                        msg = of.ofp_flow_mod()
                        msg.priority     = PRIORITY_BLOCK
                        msg.idle_timeout = 0   # permanent
                        msg.hard_timeout = 0
                        msg.match        = of.ofp_match(
                            dl_type = ethernet.IP_TYPE,
                            nw_src  = IPAddr(s),
                            nw_dst  = IPAddr(d),
                        )
                        # No actions = DROP
                        self.connection.send(msg)
                        log.warning("[PROACTIVE BLOCK] %s -> %s  dpid=%s",
                                    s, d, dpid_to_str(self.dpid))

    def _install_allow_rule(self, src_ip, dst_ip, src_mac, dst_mac,
                             in_port, out_port):
        """Install a bidirectional allow rule for an IP pair."""
        for s_ip, d_ip, i_port, o_port in [
            (src_ip, dst_ip, in_port, out_port),
            (dst_ip, src_ip, out_port, in_port),
        ]:
            msg = of.ofp_flow_mod()
            msg.priority     = PRIORITY_ALLOW
            msg.idle_timeout = IDLE_TIMEOUT
            msg.hard_timeout = HARD_TIMEOUT
            msg.match        = of.ofp_match(
                dl_type  = ethernet.IP_TYPE,
                nw_src   = IPAddr(str(s_ip)),
                nw_dst   = IPAddr(str(d_ip)),
            )
            msg.actions.append(of.ofp_action_output(port=o_port))
            self.connection.send(msg)
            log.info("[ALLOW] %s → %s  out_port=%s  dpid=%s",
                     s_ip, d_ip, o_port, dpid_to_str(self.dpid))

    def _install_block_rule(self, src_ip, dst_ip):
        """Install a drop rule for a blocked IP pair (both directions)."""
        for s_ip, d_ip in [(src_ip, dst_ip), (dst_ip, src_ip)]:
            msg = of.ofp_flow_mod()
            msg.priority     = PRIORITY_BLOCK
            msg.idle_timeout = BLOCK_TIMEOUT
            msg.hard_timeout = BLOCK_TIMEOUT * 2
            msg.match        = of.ofp_match(
                dl_type = ethernet.IP_TYPE,
                nw_src  = IPAddr(str(s_ip)),
                nw_dst  = IPAddr(str(d_ip)),
            )
            # No actions → DROP
            self.connection.send(msg)
            log.warning("[BLOCK] %s → %s  dpid=%s",
                        s_ip, d_ip, dpid_to_str(self.dpid))

    def _flood(self, packet, event):
        """Flood a packet out all ports except the one it arrived on."""
        msg = of.ofp_packet_out()
        msg.data    = event.ofp
        msg.in_port = event.port
        msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
        self.connection.send(msg)

    def _forward(self, packet, event, out_port):
        """Forward a single packet to a specific port."""
        msg = of.ofp_packet_out()
        msg.data    = event.ofp
        msg.in_port = event.port
        msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)

    # ── PacketIn handler ──────────────────────────────────────────────────────

    def _handle_PacketIn(self, event):
        packet   = event.parsed
        in_port  = event.port

        if not packet.parsed:
            log.warning("Ignoring incomplete packet")
            return

        # ── MAC learning ──────────────────────────────────────────────────────
        src_mac = packet.src
        self.mac_to_port[src_mac] = in_port

        # ── ARP: check policy before forwarding ──────────────────────────────
        if packet.type == ethernet.ARP_TYPE:
            arp_pkt = packet.payload
            src_ip  = arp_pkt.protosrc
            dst_ip  = arp_pkt.protodst

            # Block ARP if the IP pair is not whitelisted (prevents reachability)
            if not is_allowed(src_ip, dst_ip):
                log.warning("[ARP BLOCK] %s -> %s  dpid=%s",
                            src_ip, dst_ip, dpid_to_str(self.dpid))
                return  # drop silently

            dst_mac = packet.dst
            if dst_mac in self.mac_to_port:
                self._forward(packet, event, self.mac_to_port[dst_mac])
            else:
                self._flood(packet, event)
            return

        # ── IPv4 traffic: apply access-control policy ─────────────────────────
        if packet.type == ethernet.IP_TYPE:
            ip_pkt  = packet.payload
            src_ip  = ip_pkt.srcip
            dst_ip  = ip_pkt.dstip

            if is_allowed(src_ip, dst_ip):
                # Determine output port
                dst_mac  = packet.dst
                out_port = self.mac_to_port.get(dst_mac)

                if out_port is None:
                    # Destination unknown → flood and wait for learning
                    self._flood(packet, event)
                    return

                # Install persistent allow rules and forward this packet
                self._install_allow_rule(
                    src_ip, dst_ip,
                    src_mac, dst_mac,
                    in_port, out_port
                )
                self._forward(packet, event, out_port)

            else:
                # Not in whitelist → block
                self._install_block_rule(src_ip, dst_ip)
                log.warning("[DROPPED] %s → %s  dpid=%s",
                            src_ip, dst_ip, dpid_to_str(self.dpid))
                # Packet is simply not forwarded (dropped)
            return

        # ── Non-IP, non-ARP: flood ────────────────────────────────────────────
        self._flood(packet, event)


class AccessControlController(object):
    """
    Top-level component registered with POX core.
    Creates an AccessControlSwitch instance for every new switch connection.
    """

    def __init__(self):
        core.openflow.addListeners(self)
        log.info("AccessControlController started. Waiting for switches...")
        log.info("Allowed pairs: %s", WHITELIST_PAIRS)

    def _handle_ConnectionUp(self, event):
        log.info("Switch connected: dpid=%s", dpid_to_str(event.dpid))
        AccessControlSwitch(event.connection)


def launch():
    """POX entry point – called when the component is loaded."""
    core.registerNew(AccessControlController)
