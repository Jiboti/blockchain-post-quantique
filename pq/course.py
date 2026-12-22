"""Course on-spend : l'attaquant calcule la cle avant que le bloc soit mine."""
import math

import numpy as np

SCENARIOS = {               # secondes entre la cle visible et la cle privee
    "Une machine (292 s)": 292,
    "Flotte de machines (21 s)": 21,
    "Machine lente (26 jours)": 26 * 86400,
}


def formule(t_attaque, t_bloc):
    """Le delai avant le prochain bloc suit une loi exponentielle."""
    return math.exp(-t_attaque / t_bloc)


def simuler(t_attaque, t_bloc, essais=400_000, graine=1):
    d = np.random.default_rng(graine).exponential(t_bloc, essais)
    return float((d > t_attaque).mean())


def blocs_orphelins(octets, t_bloc, debit=1.25e6, latence=1.0):
    """Part de blocs perdus si deux mineurs trouvent en meme temps.

    HYPOTHESE : propagation = 1 s + taille / 10 Mbit/s, bloc transmis en entier.
    Les vrais noeuds font mieux (compact blocks) : valeur haute, a comparer
    entre schemas plutot qu'a lire en absolu.
    """
    return 1 - math.exp(-(latence + octets / debit) / t_bloc)
