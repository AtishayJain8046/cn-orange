"""
Mininet Topology – SDN Access Control
======================================
Creates a simple star topology:

        h1 (10.0.0.1)
         |
        s1 ── h2 (10.0.0.2)
         |
        h3 (10.0.0.3)
         |
        h4 (10.0.0.4)   ← unauthorized host (blocked from all others)

Policy (defined in controller):
  h1 <-> h2  ALLOWED
  h1 <-> h3  ALLOWED
  h2 <-> h3  BLOCKED
  h4 <-> *   BLOCKED

Usage:
  sudo python topology.py
"""

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.cli import CLI
from mininet.link import TCLink, Link


class AccessControlTopo(Topo):
    """Single switch, four hosts."""

    def build(self):
        # One OpenFlow switch
        s1 = self.addSwitch("s1")

        # Four hosts with static IPs
        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        h3 = self.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
        h4 = self.addHost("h4", ip="10.0.0.4/24", mac="00:00:00:00:00:04")

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)
        self.addLink(h4, s1)


def run():
    setLogLevel("info")
    topo = AccessControlTopo()

    net = Mininet(
        topo=topo,
        controller=RemoteController("c0", ip="127.0.0.1", port=6633),
        autoSetMacs=False,
    )

    net.start()
    info("\n*** Topology started\n")
    info("Hosts: h1=10.0.0.1  h2=10.0.0.2  h3=10.0.0.3  h4=10.0.0.4\n")
    info("Policy: h1<->h2 ALLOW | h1<->h3 ALLOW | h2<->h3 BLOCK | h4 BLOCK\n\n")

    CLI(net)
    net.stop()


if __name__ == "__main__":
    run()
