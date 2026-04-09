#!/bin/bash
# ============================================================
# install_fedora.sh – Install Mininet + POX on Fedora
# ============================================================
set -e

echo "==> Updating system packages..."
sudo dnf update -y

echo "==> Installing dependencies..."
sudo dnf install -y \
    git python3 python3-pip \
    openvswitch openvswitch-devel \
    net-tools iproute iperf iperf3 \
    wireshark tcpdump \
    xterm

echo "==> Starting Open vSwitch..."
sudo systemctl enable openvswitch
sudo systemctl start openvswitch

echo "==> Installing Mininet from source..."
cd /tmp
if [ ! -d "mininet" ]; then
    git clone https://github.com/mininet/mininet.git
fi
cd mininet
# Install without OpenFlow reference switch (we use OVS)
sudo ./util/install.sh -n
cd ~

echo "==> Installing POX controller..."
cd ~
if [ ! -d "pox" ]; then
    git clone https://github.com/noxrepo/pox.git
fi

echo "==> Installing Python dependencies..."
pip3 install --user twisted

echo ""
echo "============================================================"
echo " Installation complete!"
echo " POX is at: ~/pox"
echo " Next: follow the README for running the project."
echo "============================================================"
