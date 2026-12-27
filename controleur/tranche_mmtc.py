import os
import yaml
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

FICHIER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "politique_mmtc.yml")


class TrancheMMTC(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        with open(FICHIER) as f:
            self.politique = yaml.safe_load(f)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def connexion(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        # 1. Supprimer les anciennes regles de la tranche
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp, command=ofp.OFPFC_DELETE, table_id=ofp.OFPTT_ALL,
            cookie=self.politique["cookie"], cookie_mask=0xFFFFFFFFFFFFFFFF,
            out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY))
        dp.send_msg(parser.OFPBarrierRequest(dp))
        # 2. Rejet par defaut en premier, puis les autorisations
        self.ajouter(dp, 0, parser.OFPMatch(), autoriser=False)
        self.ajouter(dp, 10, parser.OFPMatch(eth_type=0x0800), autoriser=False)
        self.ajouter(dp, 100, parser.OFPMatch(eth_type=0x0806))  # ARP
        for flux in self.politique["flux_autorises"]:
            self.autoriser_flux(dp, flux)
        self.logger.info("Politique installee sur s%s", dp.id)

    def autoriser_flux(self, dp, flux):
        parser = dp.ofproto_parser
        proto = flux["protocole"]
        numero = {"tcp": 6, "udp": 17}[proto]
        aller = {"eth_type": 0x0800, "ip_proto": numero,
                 "ipv4_src": self.ip(flux["source"]),
                 "ipv4_dst": self.ip(flux["destination"]),
                 proto + "_dst": flux["port"]}
        self.ajouter(dp, 200, parser.OFPMatch(**aller))
        if proto == "tcp":  # TCP a besoin du chemin retour
            retour = {"eth_type": 0x0800, "ip_proto": numero,
                      "ipv4_src": self.ip(flux["destination"]),
                      "ipv4_dst": self.ip(flux["source"]),
                      "tcp_src": flux["port"]}
            self.ajouter(dp, 200, parser.OFPMatch(**retour))

    @staticmethod
    def ip(valeur):
        if "/" in valeur:
            adresse, prefixe = valeur.split("/")
            masque = (0xFFFFFFFF << (32 - int(prefixe))) & 0xFFFFFFFF
            return adresse, ".".join(str((masque >> d) & 255) for d in (24, 16, 8, 0))
        return valeur

    def ajouter(self, dp, priorite, match, autoriser=True):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        instructions = []
        if autoriser:
            actions = [parser.OFPActionOutput(ofp.OFPP_NORMAL)]
            instructions = [parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp, cookie=self.politique["cookie"], priority=priorite,
            match=match, instructions=instructions))
