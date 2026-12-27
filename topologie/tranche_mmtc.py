#!/usr/bin/env python3
import argparse
import os
from subprocess import run, check_call, DEVNULL
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

p = argparse.ArgumentParser()
p.add_argument("--capteurs", type=int, default=4, choices=range(4, 21))
args = p.parse_args()
setLogLevel("info")

net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=True)
net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
s1, s2, s3, s4 = [net.addSwitch(f"s{i}", protocols="OpenFlow13") for i in range(1, 5)]

# Capteurs : impairs sur s1, pairs sur s2
for i in range(1, args.capteurs + 1):
    c = net.addHost(f"c{i}", ip=f"10.10.0.{i}/24", defaultRoute="via 10.10.0.254")
    net.addLink(c, s1 if i % 2 else s2)

# Centre de collecte
for nom, ip in (("col", "10.20.0.10"), ("adm", "10.20.0.20")):
    h = net.addHost(nom, ip=f"{ip}/24", defaultRoute="via 10.20.0.254")
    net.addLink(h, s4)

net.addLink(s1, s3)
net.addLink(s2, s3)

try:
    net.start()
    # Pare-feu : conteneur sans reseau Docker, relie a s3 et s4
    run(["docker", "rm", "-f", "fw"], stdout=DEVNULL, stderr=DEVNULL)
    check_call(["docker", "run", "-d", "--name", "fw", "--network", "none",
                "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1",
                "-v", os.path.abspath("vnf/conf") + ":/etc/tranche:ro", "tp8/fw-nft:1.0"])
    check_call(["ovs-docker", "add-port", "s3", "eth1", "fw", "--ipaddress=10.10.0.254/24"])
    check_call(["ovs-docker", "add-port", "s4", "eth2", "fw", "--ipaddress=10.20.0.254/24"])
    CLI(net)
finally:
    run(["ovs-docker", "del-ports", "s3", "fw"])
    run(["ovs-docker", "del-ports", "s4", "fw"])
    run(["docker", "rm", "-f", "fw"], stdout=DEVNULL)
    net.stop()
