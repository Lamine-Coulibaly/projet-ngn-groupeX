import os
import json
import ipaddress
import yaml
from ryu.base import app_manager
from ryu.app.ofctl import api as ofctl_api
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from webob import Response
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

FICHIER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "politique_mmtc.yml")


class TrancheMMTC(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths = {}
        kwargs["wsgi"].register(TrancheAPI, {"app": self})
        with open(FICHIER) as f:
            self.politique = yaml.safe_load(f)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def connexion(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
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

    # --- Mise a jour a chaud : les regles de rejet ne sont jamais retirees ---
    def matchs(self, politique):
        resultat = []
        for f in politique["flux_autorises"]:
            numero = {"tcp": 6, "udp": 17}[f["protocole"]]
            base = {"eth_type": 0x0800, "ip_proto": numero}
            src, dst = self.ip(f["source"]), self.ip(f["destination"])
            resultat.append(dict(base, ipv4_src=src, ipv4_dst=dst,
                                 **{f["protocole"] + "_dst": f["port"]}))
            if f["protocole"] == "tcp":
                resultat.append(dict(base, ipv4_src=dst, ipv4_dst=src, tcp_src=f["port"]))
        return resultat

    def appliquer(self, nouvelle):
        avant, apres = self.matchs(self.politique), self.matchs(nouvelle)
        for dp in list(self.datapaths.values()):
            ofp, parser = dp.ofproto, dp.ofproto_parser
            # 1. retirer les autorisations revoquees
            for m in [m for m in avant if m not in apres]:
                dp.send_msg(parser.OFPFlowMod(
                    datapath=dp, command=ofp.OFPFC_DELETE_STRICT, priority=200,
                    match=parser.OFPMatch(**m), out_port=ofp.OFPP_ANY,
                    out_group=ofp.OFPG_ANY))
            dp.send_msg(parser.OFPBarrierRequest(dp))
            # 2. ajouter les nouvelles
            for m in [m for m in apres if m not in avant]:
                self.ajouter(dp, 200, parser.OFPMatch(**m))
        self.politique = nouvelle

    def valider(self, p):
        try:
            if p["tranche"] != self.politique["tranche"] or p["cookie"] != self.politique["cookie"]:
                return "tranche et cookie non modifiables"
            if p["reseau_capteurs"] != self.politique["reseau_capteurs"]:
                return "reseau_capteurs non modifiable"
            capteurs = ipaddress.ip_network(p["reseau_capteurs"])
            collecte = ipaddress.ip_network("10.20.0.0/24")
            for f in p["flux_autorises"]:
                if f["protocole"] not in ("tcp", "udp"):
                    return "protocole invalide : tcp ou udp"
                if type(f["port"]) is not int or not 1 <= f["port"] <= 65535:
                    return "port invalide : entier de 1 a 65535"
                a = ipaddress.ip_network(f["source"])
                b = ipaddress.ip_network(f["destination"])
                if not ((a.subnet_of(capteurs) and b.subnet_of(collecte)) or
                        (a.subnet_of(collecte) and b.subnet_of(capteurs))):
                    return "flux autorise uniquement entre capteurs et collecte"
        except (KeyError, TypeError, ValueError) as e:
            return "schema invalide : %s" % e
        return None

    def regles(self):
        resultat = {}
        for dpid, dp in sorted(self.datapaths.items()):
            parser = dp.ofproto_parser
            demande = parser.OFPFlowStatsRequest(
                dp, cookie=self.politique["cookie"], cookie_mask=0xFFFFFFFFFFFFFFFF)
            reponses = ofctl_api.send_msg(
                self, demande, reply_cls=parser.OFPFlowStatsReply, reply_multi=True)
            resultat["s%d" % dpid] = [
                {"priorite": r.priority, "match": dict(r.match.items()),
                 "autorise": bool(r.instructions), "paquets": r.packet_count}
                for rep in reponses for r in rep.body]
        return resultat


def reponse(donnees, code=200):
    return Response(content_type="application/json", status=code,
                    body=json.dumps(donnees, indent=2).encode("utf-8"))


class TrancheAPI(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.app = data["app"]

    @route("tranche", "/tranche/mmtc/politique", methods=["GET"])
    def lire(self, req, **kwargs):
        return reponse(self.app.politique)

    @route("tranche", "/tranche/mmtc/regles", methods=["GET"])
    def lire_regles(self, req, **kwargs):
        return reponse(self.app.regles())

    @route("tranche", "/tranche/mmtc/politique", methods=["PUT"])
    def ecrire(self, req, **kwargs):
        try:
            nouvelle = json.loads(req.body)
        except ValueError:
            return reponse({"erreur": "JSON invalide"}, 400)
        erreur = self.app.valider(nouvelle)
        if erreur:
            self.app.logger.warning("PUT refuse de %s : %s", req.remote_addr, erreur)
            return reponse({"erreur": erreur}, 400)
        self.app.appliquer(nouvelle)
        self.app.logger.info("Politique modifiee par %s : %s", req.remote_addr, nouvelle)
        return reponse(nouvelle)
