"""
Regression / Validation Tests – SDN Access Control
====================================================
Runs automated ping and iperf tests inside Mininet and asserts
expected allow/block behaviour.

Usage (from project root):
  sudo python tests/test_access_control.py

Requirements:
  - POX controller must already be running on 127.0.0.1:6633
  - Run as root (sudo)
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.log import setLogLevel, info, error
from mininet.link import TCLink
from topology.topology import AccessControlTopo


# ── ANSI colours for readable output ─────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"

PASS = f"{GREEN}[PASS]{RESET}"
FAIL = f"{RED}[FAIL]{RESET}"


def ping_test(src, dst, expected_reachable, label=""):
    """
    Ping src → dst once.
    Returns True if the result matches the expectation.
    """
    result = src.cmd(f"ping -c 3 -W 2 {dst.IP()}")
    received = "0 received" not in result and "3 received" in result or \
               ("1 received" in result or "2 received" in result or "3 received" in result)

    # More robust: check packet loss percentage
    if "100% packet loss" in result:
        reachable = False
    elif " 0% packet loss" in result:
        reachable = True
    else:
        reachable = False   # partial loss → treat as blocked for strict policy

    ok = (reachable == expected_reachable)
    status = PASS if ok else FAIL
    direction = "ALLOW" if expected_reachable else "BLOCK"
    print(f"  {status}  [{direction}] {src.name}({src.IP()}) → "
          f"{dst.name}({dst.IP()})  reachable={reachable}  {label}")
    return ok


def iperf_test(src, dst, expected_reachable, label=""):
    """
    Run a 5-second iperf TCP test src → dst.
    Returns True if result matches expectation.
    """
    dst.cmd("iperf -s -D")          # start iperf server in background
    import time; time.sleep(0.5)

    result = src.cmd(f"iperf -c {dst.IP()} -t 5 2>&1")
    dst.cmd("kill %iperf 2>/dev/null")

    connected = "connected" in result.lower() and "bits/sec" in result.lower()
    ok = (connected == expected_reachable)
    status = PASS if ok else FAIL
    direction = "ALLOW" if expected_reachable else "BLOCK"
    # Extract throughput if available
    throughput = ""
    for line in result.splitlines():
        if "bits/sec" in line:
            throughput = line.strip()
    print(f"  {status}  [{direction}] iperf {src.name} → {dst.name}  "
          f"connected={connected}  {throughput}  {label}")
    return ok


def run_tests():
    setLogLevel("warning")   # suppress Mininet noise during tests

    topo = AccessControlTopo()
    net  = Mininet(
        topo=topo,
        controller=RemoteController("c0", ip="127.0.0.1", port=6633),
        link=TCLink,
        autoSetMacs=False,
    )
    net.start()

    import time
    time.sleep(2)   # give controller time to connect and push rules

    h1 = net.get("h1")
    h2 = net.get("h2")
    h3 = net.get("h3")
    h4 = net.get("h4")

    results = []

    print("\n" + "="*60)
    print("  SDN ACCESS CONTROL – REGRESSION TEST SUITE")
    print("="*60)

    # ── Scenario 1: Allowed pairs (ping) ──────────────────────────────────────
    print(f"\n{YELLOW}Scenario 1: Allowed host pairs (ping){RESET}")
    results.append(ping_test(h1, h2, expected_reachable=True,  label="h1↔h2 whitelisted"))
    results.append(ping_test(h2, h1, expected_reachable=True,  label="h2↔h1 reverse"))
    results.append(ping_test(h1, h3, expected_reachable=True,  label="h1↔h3 whitelisted"))
    results.append(ping_test(h3, h1, expected_reachable=True,  label="h3↔h1 reverse"))

    # ── Scenario 2: Blocked pairs (ping) ─────────────────────────────────────
    print(f"\n{YELLOW}Scenario 2: Blocked host pairs (ping){RESET}")
    results.append(ping_test(h2, h3, expected_reachable=False, label="h2↔h3 not whitelisted"))
    results.append(ping_test(h3, h2, expected_reachable=False, label="h3↔h2 reverse"))
    results.append(ping_test(h4, h1, expected_reachable=False, label="h4 unauthorized"))
    results.append(ping_test(h4, h2, expected_reachable=False, label="h4 unauthorized"))
    results.append(ping_test(h4, h3, expected_reachable=False, label="h4 unauthorized"))

    # ── Scenario 3: Throughput on allowed pair (iperf) ────────────────────────
    print(f"\n{YELLOW}Scenario 3: Throughput on allowed pair (iperf){RESET}")
    results.append(iperf_test(h1, h2, expected_reachable=True,  label="h1→h2 throughput"))

    # ── Scenario 4: iperf blocked pair ───────────────────────────────────────
    print(f"\n{YELLOW}Scenario 4: iperf on blocked pair{RESET}")
    results.append(iperf_test(h2, h3, expected_reachable=False, label="h2→h3 blocked"))

    # ── Regression summary ────────────────────────────────────────────────────
    passed = sum(results)
    total  = len(results)
    print("\n" + "="*60)
    colour = GREEN if passed == total else RED
    print(f"  {colour}RESULTS: {passed}/{total} tests passed{RESET}")
    print("="*60 + "\n")

    net.stop()
    return passed == total


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
