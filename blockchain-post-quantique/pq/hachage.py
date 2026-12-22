"""Fonctions de hachage : adresses, identifiants de blocs, preuve de travail."""
import hashlib


def sha256d(x: bytes) -> bytes:
    """Double SHA-256, utilise par Bitcoin pour les blocs et les transactions."""
    return hashlib.sha256(hashlib.sha256(x).digest()).digest()


def bits_zero(h: bytes) -> int:
    """Nombre de bits a zero en tete du hash."""
    return len(h) * 8 - int.from_bytes(h, "big").bit_length()


def miner(entete: bytes, difficulte: int, debut: int = 0) -> tuple[int, int]:
    """Cherche un nonce donnant `difficulte` bits a zero. Renvoie (nonce, essais)."""
    n = debut
    while bits_zero(sha256d(entete + n.to_bytes(8, "little"))) < difficulte:
        n += 1
    return n, n - debut + 1


def racine_merkle(feuilles: list[bytes]) -> bytes:
    """Racine de Merkle a la maniere de Bitcoin (dernier element duplique)."""
    niveau = [sha256d(f) for f in feuilles]
    while len(niveau) > 1:
        if len(niveau) % 2:
            niveau.append(niveau[-1])
        niveau = [sha256d(niveau[i] + niveau[i + 1]) for i in range(0, len(niveau), 2)]
    return niveau[0]
