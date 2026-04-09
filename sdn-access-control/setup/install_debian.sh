#!/bin/bash
# ============================================================
# install_debian.sh – Install Mininet + POX on Debian/Ubuntu
# ============================================================
set -e

echo "==> Updating system packages..."
sudo apt-get update -y

echo "==> Installing dependencies..."
sudo apt-get install -y \
    git python3 python3-pip \
    mininet \
    openvswitch-switch \
    net-tools iproute2 iperf iperf3 \
    wireshark tcpdump \
    xterm

echo "==> Starting Open vSwitch..."
sudo systemctl enable openvswitch-switch
sudo systemctl start openvswitch-switch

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
