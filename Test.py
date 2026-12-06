import hashlib
import math
import secrets
import time
from itertools import product

import numpy as np

N = 640
Q = 2 ** 15
NB = 8
SIGMA = 2.8
B = 2
PAS = Q >> B


def generateur():
    return np.random.default_rng(secrets.randbits(128))


def bruit(rng, forme):
    return np.rint(rng.normal(0, SIGMA, forme)).astype(np.int64)


def matrice_publique(graine, n=N):
    rng = np.random.default_rng(int.from_bytes(graine, "big"))
    return rng.integers(0, Q, (n, n), dtype=np.int64)


def centre(x):
    x = x % Q
    return np.where(x > Q // 2, x - Q, x)


def cle_finale(m, U, V):
    h = hashlib.sha256()
    h.update(m.astype(np.uint8).tobytes())
    h.update(U.astype(">u2").tobytes())
    h.update(V.astype(">u2").tobytes())
    return h.digest()


def cles_du_pc(n=N):
    graine = secrets.token_bytes(16)
    A = matrice_publique(graine, n)
    rng = generateur()
    S = bruit(rng, (n, NB))
    E = bruit(rng, (n, NB))
    P = (A @ S + E) % Q
    return (graine, P), S


def encapsuler(cle_publique, n=N):
    graine, P = cle_publique
    A = matrice_publique(graine, n)
    rng = generateur()
    Sp = bruit(rng, (NB, n))
    Ep = bruit(rng, (NB, n))
    Epp = bruit(rng, (NB, NB))
    m = np.array([secrets.randbelow(2 ** B) for _ in range(NB * NB)],
                 dtype=np.int64).reshape(NB, NB)
    U = (Sp @ A + Ep) % Q
    V = (Sp @ P + Epp + m * PAS) % Q
    return (U, V), cle_finale(m, U, V)


def decapsuler(chiffre, S):
    U, V = chiffre
    M = (V - U @ S) % Q
    m = np.rint(M / PAS).astype(np.int64) % (2 ** B)
    ecart_max = int(np.abs(centre(M - m * PAS)).max())
    return cle_finale(m, U, V), ecart_max


def attaque_naive(cle_publique, n, rayon=10, borne=12):
    graine, P = cle_publique
    A = matrice_publique(graine, n)
    cand = np.array(list(product(range(-rayon, rayon + 1), repeat=n)), dtype=np.int64)
    reste = centre(P[:, 0][None, :] - cand @ A.T)
    return cand[np.abs(reste).max(axis=1) <= borne]


if __name__ == "__main__":
    t0 = time.perf_counter()
    cle_pub, S = cles_du_pc()
    t1 = time.perf_counter()
    chiffre, cle_serveur = encapsuler(cle_pub)
    t2 = time.perf_counter()
    cle_pc, ecart = decapsuler(chiffre, S)
    t3 = time.perf_counter()

    print("Clé côté serveur :", cle_serveur.hex()[:32], "...")
    print("Clé côté PC      :", cle_pc.hex()[:32], "...")
    print("Les deux clés sont identiques :", cle_serveur == cle_pc)
    print(f"Plus grand écart de bruit : {ecart} (limite avant erreur : {PAS // 2})")
    print(f"Temps : clés du PC {1000 * (t1 - t0):.0f} ms, "
          f"serveur {1000 * (t2 - t1):.0f} ms, PC {1000 * (t3 - t2):.0f} ms")
    print("Taille de la clé publique :", 16 + cle_pub[1].size * 2, "octets")
    print("Taille du message du serveur :", (chiffre[0].size + chiffre[1].size) * 2, "octets")

    essais, rates, pire = 300, 0, 0
    for _ in range(essais):
        cp, s = cles_du_pc()
        ch, k1 = encapsuler(cp)
        k2, e = decapsuler(ch, s)
        rates += k1 != k2
        pire = max(pire, e)
    sigma_erreur = math.sqrt(2 * N * SIGMA ** 4 + SIGMA ** 2)
    print(f"Échanges ratés : {rates} sur {essais}, pire écart observé : {pire}")
    print(f"Écart-type théorique du bruit : {sigma_erreur:.0f}, "
          f"soit {PAS / 2 / sigma_erreur:.1f} écarts-types de marge")

    n_petit = 4
    cp, s = cles_du_pc(n_petit)
    trouves = attaque_naive(cp, n_petit)
    ok = len(trouves) == 1 and np.array_equal(trouves[0], s[:, 0])
    print(f"Attaque naïve avec n = {n_petit} : secret retrouvé = {ok}")
    chiffres = N * math.log10(2 * 10 + 1)
    print(f"Avec n = {N}, la même recherche couvrirait environ 10^{chiffres:.0f} secrets")
  
