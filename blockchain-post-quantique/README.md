# Blockchain post-quantique : expériences

Partie pratique du projet « Impact de l'informatique quantique aux blockchains ».
Une mini-blockchain en Python mesure ce qui change quand on remplace les signatures actuelles par des signatures post-quantiques, seules ou combinées.

## Résultats principaux

Mesures du 22 décembre 2026, un cœur Intel Xeon à 2,8 GHz (`resultats/environnement.json`).

| Expérience | Résultat |
|---|---|
| 1. Hachage et minage | À 10 bits de difficulté : 1 045 essais classiques, 25 avec Grover (simulé) |
| 2. Signatures et blocs | 6 493 transactions par bloc aujourd'hui, 924 avec ML-DSA, 904 avec Schnorr + ML-DSA |
| 3. Portefeuille | Une xpub et une seule clé cassée ouvrent 1 000 adresses sur 1 000 |
| 4. Taille des blocs | Retrouver la capacité actuelle fait grossir la chaîne 8 à 38 fois plus vite |
| 5. Temps de bloc | Attaque On-Spend : 61 % de réussite avec une machine, 97 % avec une flotte (blocs de 10 min) |

![Transactions par bloc](resultats/fig_capacite.png)

![Attaque On-Spend](resultats/fig_onspend.png)

## Lancer

Prérequis : Python 3.10 ou plus, git, CMake et un compilateur C. Au premier lancement, `liboqs-python` télécharge et compile liboqs. Sous Windows, le plus simple est WSL.

```sh
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest        # 16 tests
python lancer.py        # environ 2 minutes, écrit resultats/*.csv
python figures.py       # redessine les figures
```

## Contenu

| Fichier | Rôle |
|---|---|
| `pq/hachage.py` | SHA-256 double, minage, arbre de Merkle |
| `pq/grover.py` | Simulation de Grover sur une petite preuve de travail |
| `pq/signatures.py` | ECDSA, Schnorr, FN-DSA, ML-DSA, SLH-DSA et combinaisons hybrides |
| `pq/portefeuille.py` | Portefeuille HD (BIP-32) et attaque par la xpub |
| `pq/chaine.py` | Transactions, blocs limités en poids, validation |
| `pq/course.py` | Course entre l'attaquant et le prochain bloc |

## Vérifications

- Dérivation BIP-32 comparée au vecteur de test officiel n° 1.
- Taille d'une transaction Taproot (154 vB) et du witness P2MR (BIP-360).
- Probabilités On-Spend comparées à [arXiv:2612.13694](https://arxiv.org/abs/2612.13694).

## Limites

- Les tailles sont celles de Bitcoin, pas le code : un test sur un nœud Bitcoin reste à faire.
- Les durées incluent le surcoût de Python et varient d'une exécution à l'autre.
- Les blocs pleins répètent 6 à 40 transactions distinctes ; chaque signature est vérifiée à chaque fois.
- FN-DSA correspond à Falcon-512, sa norme (FIPS 206) n'étant pas finalisée.
- La part de blocs concurrents dépend d'une hypothèse de propagation (1 s + 10 Mbit/s).
- L'ordinateur quantique est simulé ou supposé. Code pédagogique : ne pas l'utiliser avec de vrais fonds.
