#!/usr/bin/env python3
import subprocess, sys, yaml

politique = yaml.safe_load(open("controleur/politique_mmtc.yml"))
erreurs = []

def lancer(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

for s in ("s1", "s2", "s3", "s4"):
    regles = lancer("ovs-ofctl", "-O", "OpenFlow13", "dump-flows", s).stdout.splitlines()
    autorisees = [r for r in regles if "priority=200" in r]
    attendu = sum(2 if f["protocole"] == "tcp" else 1 for f in politique["flux_autorises"])
    for f in politique["flux_autorises"]:
        if not any(f["protocole"] in r and "tp_dst=%d " % f["port"] in r for r in autorisees):
            erreurs.append("%s : regle manquante %s" % (s, f["nom"]))
    if len(autorisees) != attendu:
        erreurs.append("%s : nombre de regles inattendu" % s)
    if not any("priority=10,ip actions=drop" in r for r in regles):
        erreurs.append("%s : rejet par defaut absent" % s)

actif = lancer("docker", "exec", "fw", "nft", "-s", "list", "ruleset")
reference = lancer("docker", "exec", "fw", "cat", "/run/tranche.ref")
if actif.returncode or reference.returncode or actif.stdout != reference.stdout:
    erreurs.append("fw : derive des regles nftables")

print("\n".join(erreurs) or "Tranche conforme")
sys.exit(1 if erreurs else 0)
