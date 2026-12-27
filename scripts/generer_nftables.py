import yaml, jinja2
politique = yaml.safe_load(open("controleur/politique_mmtc.yml"))
env = jinja2.Environment(trim_blocks=True)
gabarit = env.from_string(open("vnf/nftables.conf.j2").read())
open("vnf/conf/nftables.conf", "w").write(gabarit.render(politique) + "\n")
