"""Dessine les figures du rapport a partir de resultats/*.csv."""
import csv, os
import matplotlib
from pq import course
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultats")
BLEU, ORANGE, ENCRE, GRIS, GRILLE = "#257de0", "#f47230", "#191919", "#666666", "#e4e4e4"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "text.color": ENCRE,
                     "axes.labelcolor": GRIS, "xtick.color": GRIS, "ytick.color": GRIS,
                     "axes.edgecolor": "#bbbbbb", "axes.spines.top": False, "axes.spines.right": False})


def lire(n):
    return list(csv.DictReader(open(os.path.join(R, n + ".csv"), encoding="utf-8")))


def fr(x):
    return f"{x:,}".replace(",", " ")


def finir(f, ax, titre, nom):
    ax.set_title(titre, loc="left", fontsize=13, fontweight="bold", color=ENCRE, pad=14)
    f.tight_layout(); f.savefig(os.path.join(R, nom + ".png"), dpi=170); plt.close(f)


def capacite():
    d = lire("4a_blocs")
    d = [x for x in d if x["schema"] != "Schnorr"]
    f, ax = plt.subplots(figsize=(8.6, 4.3))
    y = range(len(d))[::-1]; v = [int(x["tx_par_bloc"]) for x in d]
    ax.barh(y, v, height=.55, color=[GRIS] + [BLEU] * (len(d) - 1))
    for a, b in zip(y, v):
        ax.text(b + 70, a, fr(b), va="center")
    ax.set_yticks(y, [x["schema"] for x in d], color=ENCRE); ax.set_xticks([]); ax.spines["bottom"].set_visible(False)
    ax.set_xlim(0, 7200); ax.set_xlabel("Transactions par bloc (1 entrée, 2 sorties, limite de poids actuelle)")
    finir(f, ax, "Un bloc contient 3,5 à 20 fois moins de transactions", "fig_capacite")


def onspend():
    d = lire("5_consensus"); f, ax = plt.subplots(figsize=(8.6, 4.2)); l = .3
    for k, (cle, coul, nom) in enumerate((("Une machine (292 s)", ORANGE, "Une seule machine (292 s)"),
                                          ("Flotte de machines (21 s)", BLEU, "Flotte de machines (21 s)"))):
        for i, x in enumerate(d):
            v = 100 * course.formule(course.SCENARIOS[cle], float(x["temps_de_bloc_s"])); p = i + (k - .5) * (l + .03)
            ax.bar(p, v, l, color=coul, label=nom if i == 0 else None)
            ax.text(p, v + 2, (f"{v:.0f}" if v >= 1 else f"{v:.1f}".replace(".", ",")) + " %", ha="center")
    ax.set_xticks(range(len(d)), ["10 min\n(Bitcoin)", "2 min 30", "1 min", "12 s"], color=ENCRE)
    ax.set_yticks([0, 25, 50, 75, 100]); ax.set_ylim(0, 118); ax.grid(axis="y", color=GRILLE, lw=.8); ax.set_axisbelow(True)
    ax.set_ylabel("Attaques réussies (%)"); ax.set_xlabel("Temps moyen entre deux blocs (preuve de travail)")
    ax.legend(frameon=False, loc="upper right", ncol=2, bbox_to_anchor=(1, 1.04))
    finir(f, ax, "Accélérer les blocs ne suffit pas à arrêter l'attaque On-Spend", "fig_onspend")


def minage():
    d = lire("1b_minage_grover"); x = [int(i["difficulte_bits"]) for i in d]
    f, ax = plt.subplots(figsize=(8.6, 4))
    for cle, coul, nom in (("essais_classiques", GRIS, "Mineur classique"), ("appels_grover", BLEU, "Grover (simulé)")):
        v = [float(i[cle]) for i in d]
        ax.plot(x, v, color=coul, lw=2, marker="o", ms=8, mec="white", mew=1.5)
        ax.text(10.2, v[-1], f"{nom}\n{fr(round(v[-1]))} essais", va="center", color=ENCRE)
    ax.set_yscale("log"); ax.set_yticks([1, 10, 100, 1000], ["1", "10", "100", "1 000"]); ax.minorticks_off()
    ax.set_xticks(x); ax.set_xlim(1.7, 12.6); ax.grid(axis="y", color=GRILLE, lw=.8)
    ax.set_xlabel("Difficulté (bits à zéro exigés)"); ax.set_ylabel("Calculs de SHA-256 double")
    finir(f, ax, "Grover réduit le nombre d'essais à sa racine carrée", "fig_minage")


def feuille_de_route():
    P = [("Phase 0 · Préparer", "Soft-fork P2MR (BIP-360) : plus de clé publique visible au repos", "BIP de signatures post-quantiques, portefeuilles compatibles", "Condition : soft-fork activé"),
         ("Phase 1 · Migration volontaire", "Fonds déplacés vers des sorties P2MR à signature hybride (Schnorr + post-quantique)", "Information des détenteurs, fin de la réutilisation d'adresses", "Condition : menace crédible à court terme"),
         ("Phase 2 · Protéger les pièces exposées", "Interdire l'envoi vers des sorties vulnérables (BIP-361, phase A)", "Ralentir les dépenses P2PK (type Hourglass) pour étaler le choc d'offre", "Condition : délai de migration écoulé"),
         ("Phase 3 · Décider du sort des pièces dormantes", "Restriction des anciennes signatures, quarantaine ou inaction : un choix de gouvernance", "Récupération par preuve de connaissance de la graine (portefeuilles HD)", None)]
    f, ax = plt.subplots(figsize=(8.6, 6)); ax.axis("off"); ax.set_xlim(0, 100); ax.set_ylim(0, 100)
    for i, (t, a, b, c) in enumerate(P):
        y = 82 - i * 26.5; fin = i == 3
        ax.add_patch(FancyBboxPatch((1, y), 98, 17, boxstyle="round,pad=0,rounding_size=1.2", lw=1.8 if fin else 1,
                                    ec=BLEU if fin else "#999999", fc="#eaf2fc" if fin else "white"))
        ax.text(3, y + 12.6, t, fontweight="bold", va="center"); ax.text(3, y + 7.8, a, va="center", fontsize=10); ax.text(3, y + 3.4, b, va="center", fontsize=10)
        if c:
            ax.annotate("", (6, y - 9.3), (6, y - .2), arrowprops=dict(arrowstyle="-|>", color=GRIS)); ax.text(9, y - 4.8, c, va="center", color=GRIS, fontsize=10)
    f.tight_layout(pad=.3); f.savefig(os.path.join(R, "fig_feuille_de_route.png"), dpi=170); plt.close(f)


if __name__ == "__main__":
    capacite(); onspend(); minage(); feuille_de_route()
