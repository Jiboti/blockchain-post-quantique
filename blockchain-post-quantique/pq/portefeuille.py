"""Portefeuille HD (BIP-32) et son equivalent post-quantique.

BIP-32 permet a un serveur de creer des adresses de reception avec la seule
cle publique etendue (xpub). Cela repose sur l'addition de points de la courbe,
operation qui n'existe pas dans les signatures post-quantiques normalisees.
"""
import hashlib
import hmac
from dataclasses import dataclass

import coincurve

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
DUR = 0x80000000


def _h(c, d):
    i = hmac.new(c, d, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]


def pub(k: int) -> bytes:
    return coincurve.PrivateKey(k.to_bytes(32, "big")).public_key.format()


@dataclass
class Prive:
    k: int
    c: bytes

    def enfant(self, i):
        tete = b"\0" + self.k.to_bytes(32, "big") if i >= DUR else pub(self.k)
        g, c = _h(self.c, tete + i.to_bytes(4, "big"))
        return Prive((g + self.k) % N, c)

    def public(self):
        return Public(pub(self.k), self.c)


@dataclass
class Public:
    """Une xpub : cle publique + code de chaine."""
    p: bytes
    c: bytes

    def enfant(self, i):
        if i >= DUR:
            raise ValueError("derivation durcie impossible depuis une xpub")
        g, c = _h(self.c, self.p + i.to_bytes(4, "big"))
        return Public(coincurve.PublicKey(self.p).add(g.to_bytes(32, "big")).format(), c)


def maitre(graine: bytes) -> Prive:
    return Prive(*_h(b"Bitcoin seed", graine))


def remonter(xpub: Public, i: int, k_enfant: int) -> Prive:
    """Une xpub + UNE cle privee enfant => cle privee du compte entier."""
    g, _ = _h(xpub.c, xpub.p + i.to_bytes(4, "big"))
    return Prive((k_enfant - g) % N, xpub.c)


def adresse(p: bytes) -> str:
    """HASH160 de la cle publique, le contenu d'une adresse P2PKH/P2WPKH."""
    sha = hashlib.sha256(p).digest()
    try:
        return hashlib.new("ripemd160", sha).hexdigest()
    except ValueError:  # RIPEMD-160 absent de certaines versions d'OpenSSL
        return hashlib.sha256(sha).hexdigest()[:40]
