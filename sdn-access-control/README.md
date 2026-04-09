# SDN Access Control System – POX + Mininet

## Problem Statement

Implement an SDN-based access control system where only **whitelisted host pairs** are allowed to communicate. All other traffic is silently dropped at the switch level using OpenFlow flow rules installed by a POX controller.

### Policy

| Source | Destination | Policy  |
|--------|-------------|---------|
| h1     | h2          | ALLOW   |
| h1     | h3          | ALLOW   |
| h2     | h3          | BLOCK   |
| h4     | any         | BLOCK   |

---

## Project Structure

```
sdn-access-control/
├── controller/
│   └── access_control.py   # POX controller – packet_in + flow rule logic
├── topology/
│   └── topology.py         # Mininet topology (1 switch, 4 hosts)
├── tests/
│   └── test_access_control.py  # Automated regression tests
├── setup/
│   ├── install_fedora.sh   # Fedora setup script
│   └── install_debian.sh   # Debian/Ubuntu setup script
└── README.md
```

---

## Setup & Execution

### Prerequisites

- Linux system (Fedora or Debian/Ubuntu)
- Root / sudo access
- Internet connection (for cloning repos)

---

### Step 1 – Install Dependencies

**On Fedora:**
```bash
chmod +x setup/install_fedora.sh
./setup/install_fedora.sh
```

**On Debian/Ubuntu:**
```bash
chmod +x setup/install_debian.sh
./setup/install_debian.sh
```

Both scripts install: Mininet, Open vSwitch, POX, iperf, Wireshark/tcpdump.

---

### Step 2 – Link the Controller into POX

POX loads components from its own directory tree. Copy (or symlink) the controller:

```bash
# Replace ~/pox with your actual POX path if different
cp controller/access_control.py ~/pox/ext/access_control.py
```

---

### Step 3 – Start the POX Controller

Open **Terminal 1**:

```bash
cd ~/pox
python3 pox.py log.level --DEBUG ext.access_control
```

You should see:
```
AccessControlController started. Waiting for switches...
Allowed pairs: [('10.0.0.1', '10.0.0.2'), ('10.0.0.1', '10.0.0.3')]
```

Leave this terminal running.

---

### Step 4 – Start the Mininet Topology

Open **Terminal 2**:

```bash
cd sdn-access-control
sudo python3 topology/topology.py
```

You should see the Mininet CLI prompt:
```
mininet>
```

The POX terminal will show the switch connecting:
```
Switch connected: dpid=...
```

---

### Step 5 – Manual Testing

Inside the Mininet CLI, run the following tests:

#### Test Scenario 1 – Allowed traffic (h1 ↔ h2)
```
mininet> h1 ping -c 4 h2
```
**Expected:** 0% packet loss

#### Test Scenario 2 – Allowed traffic (h1 ↔ h3)
```
mininet> h1 ping -c 4 h3
```
**Expected:** 0% packet loss

#### Test Scenario 3 – Blocked traffic (h2 ↔ h3)
```
mininet> h2 ping -c 4 h3
```
**Expected:** 100% packet loss (no response)

#### Test Scenario 4 – Unauthorized host (h4 → any)
```
mininet> h4 ping -c 4 h1
mininet> h4 ping -c 4 h2
```
**Expected:** 100% packet loss

#### Test Scenario 5 – Throughput on allowed pair (iperf)
```
mininet> h2 iperf -s &
mininet> h1 iperf -c 10.0.0.2 -t 5
```
**Expected:** ~10 Mbps throughput (matches link bandwidth)

#### Test Scenario 6 – iperf on blocked pair
```
mininet> h3 iperf -s &
mininet> h2 iperf -c 10.0.0.3 -t 5
```
**Expected:** Connection refused / no throughput

---

### Step 6 – Inspect Flow Tables

In a **third terminal** while Mininet is running:

```bash
sudo ovs-ofctl dump-flows s1
```

After allowed traffic you'll see rules like:
```
priority=200,ip,nw_src=10.0.0.1,nw_dst=10.0.0.2 actions=output:2
priority=200,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1 actions=output:1
```

After blocked traffic:
```
priority=100,ip,nw_src=10.0.0.2,nw_dst=10.0.0.3 actions=drop
```

---

### Step 7 – Automated Regression Tests

With the POX controller still running, open a new terminal:

```bash
cd sdn-access-control
sudo python3 tests/test_access_control.py
```

Expected output:
```
============================================================
  SDN ACCESS CONTROL – REGRESSION TEST SUITE
============================================================

Scenario 1: Allowed host pairs (ping)
  [PASS]  [ALLOW] h1(10.0.0.1) → h2(10.0.0.2)  reachable=True
  [PASS]  [ALLOW] h2(10.0.0.2) → h1(10.0.0.1)  reachable=True
  [PASS]  [ALLOW] h1(10.0.0.1) → h3(10.0.0.3)  reachable=True
  [PASS]  [ALLOW] h3(10.0.0.3) → h1(10.0.0.1)  reachable=True

Scenario 2: Blocked host pairs (ping)
  [PASS]  [BLOCK] h2(10.0.0.2) → h3(10.0.0.3)  reachable=False
  ...

============================================================
  RESULTS: 11/11 tests passed
============================================================
```

---

## Troubleshooting

### POX not finding the controller module
```bash
# Make sure the file is in ~/pox/ext/
ls ~/pox/ext/access_control.py
```

### OVS not running (Fedora)
```bash
sudo systemctl start openvswitch
sudo ovs-vsctl show
```

### OVS not running (Debian)
```bash
sudo systemctl start openvswitch-switch
sudo ovs-vsctl show
```

### Mininet leftover state
```bash
sudo mn -c   # clean up any leftover Mininet state
```

### Controller port conflict
```bash
sudo lsof -i :6633   # check if port is already in use
```

---

## Architecture & Design

```
  ┌─────────────────────────────────────┐
  │         POX Controller              │
  │  access_control.py                  │
  │  ┌─────────────────────────────┐    │
  │  │ packet_in handler           │    │
  │  │  ├─ ARP → flood/forward     │    │
  │  │  └─ IP  → check whitelist   │    │
  │  │       ├─ ALLOW → install    │    │
  │  │       │   ofp_flow_mod      │    │
  │  │       │   priority=200      │    │
  │  │       └─ BLOCK → install    │    │
  │  │           drop rule         │    │
  │  │           priority=100      │    │
  │  └─────────────────────────────┘    │
  └──────────────┬──────────────────────┘
                 │ OpenFlow 1.0 (TCP 6633)
  ┌──────────────▼──────────────────────┐
  │         OVS Switch (s1)             │
  │  Flow Table:                        │
  │  [200] ip,src=h1,dst=h2 → port 2   │
  │  [200] ip,src=h2,dst=h1 → port 1   │
  │  [100] ip,src=h2,dst=h3 → DROP     │
  │  [  1] * → CONTROLLER              │
  └──┬──────┬──────┬──────┬────────────┘
     │      │      │      │
    h1     h2     h3     h4
 10.0.0.1 .2    .3    .4
```

### Flow Rule Priority Scheme

| Priority | Rule Type    | Action      |
|----------|-------------|-------------|
| 200      | Allow rule  | output:port |
| 100      | Block rule  | drop        |
| 1        | Table-miss  | controller  |

Higher priority rules match first, so explicit allow/block rules always take precedence over the table-miss fallback.

---

## References

- [Mininet Documentation](http://mininet.org/walkthrough/)
- [POX Wiki](https://noxrepo.github.io/pox-doc/html/)
- [OpenFlow 1.0 Specification](https://opennetworking.org/wp-content/uploads/2013/04/openflow-spec-v1.0.0.pdf)
- [Open vSwitch Documentation](https://docs.openvswitch.org/)
