"""Lance les cinq experiences et ecrit resultats/*.csv et resultats/environnement.json."""
import csv, datetime, hashlib, json, math, os, platform, statistics as st, time

import oqs
from pq import chaine as C, course, grover, hachage as H, portefeuille as P
from pq.signatures import message, schemas

ICI = os.path.dirname(os.path.abspath(__file__))
AN = 365.25 * 86400


def ecrire(nom, lignes):
    with open(os.path.join(ICI, "resultats", nom + ".csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, lignes[0].keys()); w.writeheader(); w.writerows(lignes)
    print("\n##", nom)
    for x in lignes:
        print("  ", x)


def chrono(f, budget=1.0, mini=5):
    """Mediane des durees d'un appel, en microsecondes."""
    d, fin = [], time.perf_counter() + budget
    while len(d) < mini or time.perf_counter() < fin:
        t = time.perf_counter_ns(); f(); d.append(time.perf_counter_ns() - t)
    return st.median(d) / 1000


def exp1_hachage():
    bloc, r = os.urandom(80), []
    for nom in ("sha256", "sha3_256", "ripemd160"):
        try:
            hashlib.new(nom, b"")
        except ValueError:
            continue
        r.append({"fonction": nom, "entree_octets": 80,
                  "us_par_hash": round(chrono(lambda: hashlib.new(nom, bloc).digest(), .3), 2)})
    a = hashlib.sha256(bloc).digest()
    ecarts = []
    for i in range(640):   # on inverse chaque bit de l'entree, un par un
        b = bytearray(bloc); b[i // 8] ^= 1 << (i % 8)
        ecarts.append(bin(int.from_bytes(a, "big") ^ int.from_bytes(hashlib.sha256(b).digest(), "big")).count("1"))
    r.append({"fonction": "avalanche sha256 : bits changes sur 256", "entree_octets": 80,
              "us_par_hash": round(st.mean(ecarts), 1)})
    ecrire("1a_hachage", r)

    lignes = []
    for d in range(2, 11, 2):
        classique = st.mean(H.miner(b"bloc %d %d" % (d, i), d)[1] for i in range(400))
        res = [grover.chercher(grover.oracle(b"bloc %d %d" % (d, i), 14, d)) for i in range(4)]
        lignes.append({"difficulte_bits": d, "essais_classiques": round(classique, 1),
                       "theorie_classique": 2 ** d, "appels_grover": round(st.mean(x[0] for x in res), 1),
                       "theorie_grover": round(math.pi / 4 * 2 ** (d / 2), 1),
                       "succes_grover": round(st.mean(x[1] for x in res), 3)})
    ecrire("1b_minage_grover", lignes)


def exp2_signatures(S):
    r = []
    for s in S:
        k, pk = s.cles(); m = message(0); sig = s.signer(k, m)
        lent = "SLH" in s.nom
        r.append({"schema": s.nom, "cle_publique_o": len(pk), "signature_o": len(sig),
                  "generation_us": round(chrono(s.cles, 1.5), 1),
                  "signature_us": round(chrono(lambda: s.signer(k, m), 3 if lent else 1.5), 1),
                  "verification_us": round(chrono(lambda: s.verifier(pk, m, sig), 1.5), 1)})
    ecrire("2_signatures", r)


def exp3_portefeuille(S):
    compte = P.maitre(hashlib.sha256(b"graine de test, ne jamais utiliser").digest()).enfant(P.DUR + 84)
    xpub = compte.public()                              # ce que connait le serveur
    serveur = [P.adresse(xpub.enfant(i).p) for i in range(1000)]
    proprio = [P.adresse(P.pub(compte.enfant(i).k)) for i in range(1000)]
    assert serveur == proprio
    # Un ordinateur quantique est SUPPOSE donner la cle d'UNE adresse deja utilisee.
    volee = compte.enfant(7).k
    retrouve = P.remonter(xpub, 7, volee)
    prises = sum(P.adresse(P.pub(retrouve.enfant(i).k)) == a for i, a in enumerate(serveur))
    r = [{"mesure": "adresses creees par le serveur avec la seule xpub", "valeur": 1000},
         {"mesure": "adresses volees avec la xpub et une seule cle cassee", "valeur": prises},
         {"mesure": "taille d'une xpub (cle + code de chaine), octets", "valeur": 65}]
    ecrire("3a_portefeuille_attaque", r)
    r = []
    for s in S:
        if " + " in s.nom:
            continue
        pk = s.cles()[1]
        r.append({"schema": s.nom,
                  "a_donner_au_serveur_pour_1000_adresses_o": 65 if not s.pq else 1000 * len(pk),
                  "generer_1000_cles_ms": round(chrono(s.cles, 1.5), 1)})
    ecrire("3b_portefeuille_serveur", r)


def exp4_chaine(S):
    lignes, ref = [], None
    for s in S:
        if s.nom == "ECDSA":
            continue
        n = 6 if "SLH" in s.nom else 40    # transactions distinctes, repetees pour remplir le bloc
        for chemin_cle in ([True, False] if s.nom == "Schnorr" else [False]):
            pool = [C.creer_tx(s, i, chemin_cle) for i in range(n)]
            ch = C.Chaine(s, difficulte=12)
            poids = pool[0].poids()
            cap = ch.capacite(poids)
            b = C.Bloc(ch.tete(), [pool[i % n] for i in range(cap)], 12)
            b.nonce, _ = H.miner(b.entete(), 12)
            durees = []
            for _ in range(3):
                t = time.perf_counter(); assert ch.valider(b); durees.append(time.perf_counter() - t)
            octets = sum(t.octets() for t in b.txs)
            ref = ref or cap
            lignes.append({"schema": s.nom + (" (Taproot actuel)" if chemin_cle else ""),
                           "taille_tx_vB": math.ceil(poids / 4), "tx_par_bloc": cap,
                           "tx_par_seconde": round(cap / 600, 2), "capacite_divisee_par": round(ref / cap, 1),
                           "bloc_Mo": round(octets / 1e6, 2),
                           "validation_bloc_ms": round(st.median(durees) * 1000),
                           "validation_us_par_tx": round(st.median(durees) * 1e6 / cap, 1),
                           "croissance_Go_par_an": round(octets * AN / 600 / 1e9)})
    ecrire("4a_blocs", lignes)

    r = []
    for nom in ("Schnorr", "FN-DSA-512", "ML-DSA-44", "SLH-DSA-128s"):
        s = next(x for x in S if x.nom == nom); tx = C.creer_tx(s, 0)
        for facteur in (4, 8, 16):
            for limite in (4, 8, 16):
                # le poids non witness est multiplie par `facteur` ; la limite suit
                # pour garder 1 Mo de donnees hors witness par tranche de 4 MWU.
                pmax = limite * 1_000_000 * facteur // 4
                cap = pmax // tx.poids(facteur)
                r.append({"schema": nom, "reduction_witness": f"1/{facteur}", "limite_bloc": f"x{limite // 4}",
                          "tx_par_bloc": cap, "bloc_Mo": round(cap * tx.octets() / 1e6, 2),
                          "croissance_Go_par_an": round(cap * tx.octets() * AN / 600 / 1e9)})
    ecrire("4b_parametres_du_bloc", r)


def exp5_consensus():
    r = []
    for t_bloc in (600, 150, 60, 12):
        l = {"temps_de_bloc_s": t_bloc}
        for nom, t in course.SCENARIOS.items():
            l[nom + " simule_%"] = round(100 * course.simuler(t, t_bloc), 1)
            l[nom + " formule_%"] = round(100 * course.formule(t, t_bloc), 1)
        l["blocs_orphelins_4Mo_% (hypothese)"] = round(100 * course.blocs_orphelins(4e6, t_bloc), 1)
        r.append(l)
    ecrire("5_consensus", r)


if __name__ == "__main__":
    S = schemas()
    modele = next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if "model name" in l), "") \
        if os.path.exists("/proc/cpuinfo") else platform.processor()
    json.dump({"date": str(datetime.date.today()), "processeur": modele, "python": platform.python_version(),
               "liboqs": oqs.oqs_version(), "systeme": platform.system(), "coeurs_utilises": 1},
              open(os.path.join(ICI, "resultats", "environnement.json"), "w"), indent=2)
    exp1_hachage(); exp2_signatures(S); exp3_portefeuille(S); exp4_chaine(S); exp5_consensus()
