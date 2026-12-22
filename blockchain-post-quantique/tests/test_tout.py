import hashlib, math, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from pq import chaine as C, course, grover, hachage as H, portefeuille as P
from pq.signatures import schemas

S = {s.nom: s for s in schemas()}


@pytest.mark.parametrize("nom", list(S))
def test_signature_valide_et_falsifiee(nom):
    s = S[nom]; k, pk = s.cles(); m = hashlib.sha256(b"a").digest()
    sig = s.signer(k, m)
    assert s.verifier(pk, m, sig)
    assert not s.verifier(pk, hashlib.sha256(b"b").digest(), sig)


def test_hybride_refuse_si_une_moitie_est_fausse():
    s = S["Schnorr + ML-DSA-44"]; k, pk = s.cles(); m = hashlib.sha256(b"a").digest()
    sig = s.signer(k, m)
    autre = s.signer(k, hashlib.sha256(b"b").digest())
    assert not s.verifier(pk, m, autre[:64] + sig[64:])
    assert not s.verifier(pk, m, sig[:64] + autre[64:])


def test_bip32_vecteur_officiel_1():
    # BIP-32, test vector 1, chaine m/0H/1
    m = P.maitre(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    assert m.k == 0xe8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35
    e = m.enfant(P.DUR).enfant(1)
    assert e.k == 0x3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368
    assert m.enfant(P.DUR).public().enfant(1).p == P.pub(e.k)


def test_remonter_au_compte():
    compte = P.maitre(b"\1" * 16).enfant(P.DUR + 84)
    assert P.remonter(compte.public(), 7, compte.enfant(7).k).k == compte.k


def test_taille_taproot_reelle():
    # Une transaction P2TR 1 entree / 2 sorties fait 154 vB sur Bitcoin.
    tx = C.creer_tx(S["Schnorr"], 0, chemin_cle=True)
    assert len(tx.base) == 137 and math.ceil(tx.poids() / 4) == 154


def test_witness_p2mr_conforme_bip360():
    # BIP-360 : witness de 103 + 32*m octets pour une feuille Schnorr, m = 1 ici.
    assert len(C.creer_tx(S["Schnorr"], 0).witness()) == 103 + 32


def test_chaine_refuse_une_signature_modifiee():
    ch = C.Chaine(S["ML-DSA-44"], difficulte=8)
    ch.ajouter([C.creer_tx(ch.schema, i) for i in range(3)])
    tx = C.creer_tx(ch.schema, 9); tx.base = C.base_tx(10)
    with pytest.raises(ValueError):
        ch.ajouter([tx])


def test_grover_et_course():
    tours, p = grover.chercher(grover.oracle(b"x", 12, 8))
    assert p > .85 and tours < 30
    assert abs(course.simuler(292, 600) - course.formule(292, 600)) < .005
    # valeurs publiees dans arXiv:2612.13694 pour Bitcoin
    assert round(course.formule(292, 600), 2) == .61
    assert round(course.formule(21, 600), 2) == .97
