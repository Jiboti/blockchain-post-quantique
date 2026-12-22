"""Une interface unique pour les signatures classiques, post-quantiques et hybrides.

Un schema hybride exige que TOUTES ses signatures soient valides : il tient
tant qu'au moins un des deux schemas tient.
"""
import hashlib
import warnings

import coincurve

warnings.filterwarnings("ignore")
import oqs  # noqa: E402


class Ecdsa:
    nom, pq = "ECDSA", False

    def cles(self):
        k = coincurve.PrivateKey()
        return k, k.public_key.format()

    def signer(self, k, m):
        return k.sign(m, hasher=None)

    def verifier(self, pk, m, s):
        return coincurve.PublicKey(pk).verify(s, m, hasher=None)


class Schnorr:
    nom, pq = "Schnorr", False

    def cles(self):
        k = coincurve.PrivateKey()
        return k, k.public_key.format()[1:]

    def signer(self, k, m):
        return k.sign_schnorr(m)

    def verifier(self, pk, m, s):
        return coincurve.PublicKeyXOnly(pk).verify(s, m)


class Oqs:
    """Schema post-quantique fourni par liboqs."""
    pq = True

    def __init__(self, nom, algo, taille_fixe=None):
        self.nom, self.algo, self.taille_fixe = nom, algo, taille_fixe
        self.v = oqs.Signature(algo)

    def cles(self):
        s = oqs.Signature(self.algo)
        pk = s.generate_keypair()
        return s, pk

    def signer(self, k, m):
        s = k.sign(m)
        # Falcon : longueur variable. On resigne si besoin puis on complete a
        # 666 octets, la taille du format a longueur fixe.
        while self.taille_fixe and len(s) > self.taille_fixe - 2:
            s = k.sign(m)
        if self.taille_fixe:
            s = len(s).to_bytes(2, "big") + s
            s = s.ljust(self.taille_fixe, b"\0")
        return s

    def verifier(self, pk, m, s):
        if self.taille_fixe:
            s = s[2:2 + int.from_bytes(s[:2], "big")]
        return self.v.verify(m, s, pk)


class Hybride:
    pq = True

    def __init__(self, a, b):
        self.a, self.b, self.nom = a, b, f"{a.nom} + {b.nom}"

    def cles(self):
        (ka, pa), (kb, pb) = self.a.cles(), self.b.cles()
        self.coupe_pk = len(pa)
        return (ka, kb), pa + pb

    def signer(self, k, m):
        sa, sb = self.a.signer(k[0], m), self.b.signer(k[1], m)
        self.coupe_sig = len(sa)
        return sa + sb

    def verifier(self, pk, m, s):
        return (self.a.verifier(pk[:self.coupe_pk], m, s[:self.coupe_sig])
                and self.b.verifier(pk[self.coupe_pk:], m, s[self.coupe_sig:]))


def schemas():
    fn = Oqs("FN-DSA-512", "Falcon-512", 666)
    ml = Oqs("ML-DSA-44", "ML-DSA-44")
    slh = Oqs("SLH-DSA-128s", "SLH_DSA_PURE_SHA2_128S")
    return [Ecdsa(), Schnorr(), fn, ml, slh,
            Hybride(Schnorr(), fn), Hybride(Schnorr(), ml),
            Hybride(Schnorr(), slh), Hybride(ml, slh)]


def message(i: int) -> bytes:
    return hashlib.sha256(b"transaction %d" % i).digest()
