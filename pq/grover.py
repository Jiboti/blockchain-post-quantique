"""Simulation exacte de Grover sur une toute petite preuve de travail."""
import math

import numpy as np

from .hachage import bits_zero, sha256d


def oracle(entete: bytes, bits_nonce: int, difficulte: int) -> np.ndarray:
    """Tableau des nonces gagnants (construit classiquement, pour la simulation)."""
    return np.array([bits_zero(sha256d(entete + n.to_bytes(8, "little"))) >= difficulte
                     for n in range(2 ** bits_nonce)])


def chercher(gagnants: np.ndarray) -> tuple[int, float]:
    """Renvoie (nombre d'appels a SHA-256d quantique, probabilite de succes)."""
    n, m = len(gagnants), int(gagnants.sum())
    angle = math.asin(math.sqrt(m / n))
    tours = max(1, math.floor(math.pi / (4 * angle)))
    a = np.full(n, 1 / math.sqrt(n))
    for _ in range(tours):
        a[gagnants] *= -1          # l'oracle marque les nonces gagnants
        a = 2 * a.mean() - a       # inversion autour de la moyenne
    return tours, float((a[gagnants] ** 2).sum())
