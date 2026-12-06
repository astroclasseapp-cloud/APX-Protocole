import hashlib
import hmac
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
LONG_MU = NB * NB * B // 8


def xof(domaine, *morceaux, longueur):
    h = hashlib.shake_256(bytes([domaine]))
    for m in morceaux:
        h.update(m)
    return h.digest(longueur)


def table_gauss():
    z = sum(math.exp(-k * k / (2 * SIGMA ** 2)) for k in range(-40, 41))
    cumul, table = 0.0, []
    for i in range(13):
        cumul += (1 if i == 0 else 2) * math.exp(-i * i / (2 * SIGMA ** 2)) / z
        table.append(round(cumul * Q))
    table[-1] = Q - 1
    return np.array(table, dtype=np.int64)


TABLE = table_gauss()


def matrice_publique(graine, n=N):
    brut = hashlib.shake_128(graine).digest(2 * n * n)
    return (np.frombuffer(brut, dtype="<u2").astype(np.int64) & (Q - 1)).reshape(n, n)


def bruit(graine, domaine, forme):
    nb = int(np.prod(forme))
    brut = np.frombuffer(xof(domaine, graine, longueur=2 * nb), dtype="<u2").astype(np.int64)
    amplitude = np.searchsorted(TABLE, brut >> 1, side="left")
    return np.where((brut & 1) == 1, -amplitude, amplitude).reshape(forme)


def centre(x):
    x = x % Q
    return np.where(x > Q // 2, x - Q, x)


def encoder(mu):
    bits = np.unpackbits(np.frombuffer(mu, dtype=np.uint8), bitorder="little").astype(np.int64)
    return (bits[0::2] + 2 * bits[1::2]).reshape(NB, NB)


def decoder(m):
    v = m.reshape(-1)
    bits = np.empty(2 * v.size, dtype=np.uint8)
    bits[0::2] = v & 1
    bits[1::2] = v >> 1
    return np.packbits(bits, bitorder="little").tobytes()


def octets(M):
    return M.astype(">u2").tobytes()


def empreinte(graine_A, P):
    return xof(12, graine_A, octets(P), longueur=32)


def chiffrer(graine_A, P, mu, pkh, n=N):
    A = matrice_publique(graine_A, n)
    donnees = xof(10, pkh, mu, longueur=64)
    graine_bruit, k = donnees[:32], donnees[32:]
    Sp = bruit(graine_bruit, 3, (NB, n))
    Ep = bruit(graine_bruit, 4, (NB, n))
    Epp = bruit(graine_bruit, 5, (NB, NB))
    U = (Sp @ A + Ep) % Q
    V = (Sp @ P + Epp + encoder(mu) * PAS) % Q
    return U, V, k


def cle_partagee(U, V, secret):
    return xof(11, octets(U), octets(V), secret, longueur=16)


def cles_du_pc(n=N):
    graine_A = secrets.token_bytes(16)
    graine_secret = secrets.token_bytes(32)
    rejet = secrets.token_bytes(32)
    A = matrice_publique(graine_A, n)
    S = bruit(graine_secret, 1, (n, NB))
    E = bruit(graine_secret, 2, (n, NB))
    P = (A @ S + E) % Q
    return (graine_A, P), (S, rejet, empreinte(graine_A, P))


def encapsuler(cle_publique, n=N):
    graine_A, P = cle_publique
    mu = secrets.token_bytes(LONG_MU)
    U, V, k = chiffrer(graine_A, P, mu, empreinte(graine_A, P), n)
    return (U, V), cle_partagee(U, V, k)


def decapsuler(chiffre, cle_publique, cle_secrete, n=N):
    graine_A, P = cle_publique
    S, rejet, pkh = cle_secrete
    U, V = chiffre
    M = (V - U @ S) % Q
    m = np.rint(M / PAS).astype(np.int64) % (2 ** B)
    ecart_max = int(np.abs(centre(M - m * PAS)).max())
    U2, V2, k = chiffrer(graine_A, P, decoder(m), pkh, n)
    valide = hmac.compare_digest(octets(U) + octets(V), octets(U2) + octets(V2))
    return cle_partagee(U, V, k if valide else rejet), ecart_max


def attaque_naive(cle_publique, n, rayon=10, borne=14):
    graine_A, P = cle_publique
    A = matrice_publique(graine_A, n)
    cand = np.array(list(product(range(-rayon, rayon + 1), repeat=n)), dtype=np.int64)
    reste = centre(P[:, 0][None, :] - cand @ A.T)
    return cand[np.abs(reste).max(axis=1) <= borne]


if __name__ == "__main__":
    t0 = time.perf_counter()
    cle_pub, cle_sec = cles_du_pc()
    t1 = time.perf_counter()
    chiffre, cle_serveur = encapsuler(cle_pub)
    t2 = time.perf_counter()
    cle_pc, ecart = decapsuler(chiffre, cle_pub, cle_sec)
    t3 = time.perf_counter()

    print("Clé côté serveur :", cle_serveur.hex())
    print("Clé côté PC      :", cle_pc.hex())
    print("Les deux clés sont identiques :", cle_serveur == cle_pc)
    print(f"Plus grand écart de bruit : {ecart} (limite avant erreur : {PAS // 2})")
    print(f"Temps : clés du PC {1000 * (t1 - t0):.0f} ms, "
          f"serveur {1000 * (t2 - t1):.0f} ms, PC {1000 * (t3 - t2):.0f} ms")
    print("Taille de la clé publique :", 16 + cle_pub[1].size * 2, "octets")
    print("Taille du message du serveur :", (chiffre[0].size + chiffre[1].size) * 2, "octets")

    V_abime = chiffre[1].copy()
    V_abime[0, 0] = (V_abime[0, 0] + 1) % Q
    cle_abimee, _ = decapsuler((chiffre[0], V_abime), cle_pub, cle_sec)
    print("Message modifié d'une seule case : clé différente, sans erreur ->",
          cle_abimee != cle_serveur)

    essais, rates, pire = 300, 0, 0
    for _ in range(essais):
        cp, cs = cles_du_pc()
        ch, k1 = encapsuler(cp)
        k2, e = decapsuler(ch, cp, cs)
        rates += k1 != k2
        pire = max(pire, e)
    sigma_erreur = math.sqrt(2 * N * SIGMA ** 4 + SIGMA ** 2)
    print(f"Échanges ratés : {rates} sur {essais}, pire écart observé : {pire}")
    print(f"Écart-type théorique du bruit : {sigma_erreur:.0f}, "
          f"soit {PAS / 2 / sigma_erreur:.1f} écarts-types de marge")

    n_petit = 4
    cp, cs = cles_du_pc(n_petit)
    trouves = attaque_naive(cp, n_petit)
    ok = len(trouves) == 1 and np.array_equal(trouves[0], cs[0][:, 0])
    print(f"Attaque naïve avec n = {n_petit} : secret retrouvé = {ok}")
    chiffres = N * math.log10(2 * 10 + 1)
    print(f"Avec n = {N}, la même recherche couvrirait environ 10^{chiffres:.0f} secrets")
