"""Mini-blockchain : transactions signees, blocs limites en poids, preuve de travail.

La transaction reprend les tailles de Bitcoin (1 entree, 2 sorties de type
P2TR/P2MR). La cle et la signature sont dans le witness.
"""
from dataclasses import dataclass, field

from .hachage import bits_zero, miner, racine_merkle, sha256d

POIDS_MAX = 4_000_000   # unites de poids par bloc
FACTEUR = 4             # un octet hors witness compte 4, un octet de witness 1


def varint(n):
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little")


def pousser(x):
    """Empile une donnee dans un script (prefixe de longueur)."""
    n = len(x)
    if n < 76:
        return bytes([n]) + x
    return (b"\x4c" + bytes([n]) if n < 256 else b"\x4d" + n.to_bytes(2, "little")) + x


@dataclass
class Transaction:
    base: bytes
    pk: bytes
    sig: bytes = b""
    chemin_cle: bool = False   # True : Taproot actuel ; False : P2MR a 2 feuilles

    def message(self):
        return sha256d(self.base)

    def witness(self):
        if self.chemin_cle:
            e = [self.sig]
        else:
            e = [self.sig, pousser(self.pk) + b"\xac", bytes(33)]
        return bytes([len(e)]) + b"".join(varint(len(x)) + x for x in e)

    def octets(self):
        return len(self.base) + 2 + len(self.witness())

    def poids(self, facteur=FACTEUR):
        return len(self.base) * facteur + 2 + len(self.witness())


def base_tx(i: int) -> bytes:
    """Partie hors witness : 137 octets, comme une vraie transaction 1 -> 2."""
    entree = sha256d(b"utxo %d" % i) + bytes(4) + b"\0" + b"\xff" * 4
    sorties = b"".join((1000 + j).to_bytes(8, "little") + b"\x22\x52\x20"
                       + sha256d(b"dest %d %d" % (i, j)) for j in range(2))
    return b"\2\0\0\0" + b"\1" + entree + b"\2" + sorties + bytes(4)


def creer_tx(schema, i, chemin_cle=False):
    k, pk = schema.cles()
    tx = Transaction(base_tx(i), pk, chemin_cle=chemin_cle)
    tx.sig = schema.signer(k, tx.message())
    return tx


@dataclass
class Bloc:
    precedent: bytes
    txs: list
    difficulte: int
    nonce: int = 0

    def entete(self):
        return self.precedent + racine_merkle([t.base for t in self.txs])

    def hash(self):
        return sha256d(self.entete() + self.nonce.to_bytes(8, "little"))


@dataclass
class Chaine:
    schema: object
    difficulte: int = 12
    poids_max: int = POIDS_MAX
    facteur: int = FACTEUR
    blocs: list = field(default_factory=list)

    def tete(self):
        return self.blocs[-1].hash() if self.blocs else bytes(32)

    def capacite(self, poids_tx):
        return self.poids_max // poids_tx

    def ajouter(self, txs):
        b = Bloc(self.tete(), txs, self.difficulte)
        b.nonce, essais = miner(b.entete(), self.difficulte)
        if not self.valider(b):
            raise ValueError("bloc refuse")
        self.blocs.append(b)
        return essais

    def valider(self, b):
        """Ce que fait un noeud : chainage, travail, poids, puis signatures."""
        return (b.precedent == self.tete()
                and bits_zero(b.hash()) >= self.difficulte
                and sum(t.poids(self.facteur) for t in b.txs) <= self.poids_max
                and all(self.schema.verifier(t.pk, t.message(), t.sig) for t in b.txs))
