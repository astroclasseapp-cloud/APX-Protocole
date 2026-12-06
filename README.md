# AKX protocol

AKX (Astroclasse Keys Exchange) est un échange de clés à base de bruit, écrit pour apprendre comment on fabrique une clé commune que même un ordinateur quantique aurait du mal à retrouver.

Au départ, il y avait un schéma simple : une clé privée pour le PC (105), une pour le serveur (20), et une clé publique (4/21) qui relie les deux par une multiplication. Ça se casse tout de suite, puisqu'on divise aussi facilement qu'on multiplie. La suite du projet remplace la multiplication par du bruit : on publie un produit de matrices auquel on ajoute de petites erreurs tirées au hasard, et retrouver le secret à partir de là est un problème qu'on ne sait pas résoudre rapidement. Il s'appelle LWE (Learning With Errors).

Le détail, étape par étape, est dans `Chiffrement AKX.pdf`.

## Le code

`Test.py` fait un échange complet. Le PC fabrique une clé publique, le serveur tire une clé de 128 bits au hasard et la cache dans sa réponse, puis le PC la retrouve en arrondissant. Les paramètres sont ceux de FrodoKEM-640 (n = 640, q = 2^15, bruit d'écart-type 2,8). Tout l'aléa vient de SHAKE-256, et le PC vérifie à la fin que le message du serveur n'a pas été modifié, à la manière de FrodoKEM.

À la fin, le script modifie une case du message pour montrer qu'il est rejeté, lance 300 échanges de suite, puis une attaque par force brute sur une version minuscule (n = 4) pour montrer pourquoi la dimension compte.

Pour le lancer :

    pip install numpy
    python Test.py

## Limites

Ce n'est pas une invention. La construction vient de Regev (2005) et de FrodoKEM, refaite ici à petite échelle.

Ce code n'a pas été relu par des cryptographes et ne doit pas protéger de vraies données. Les calculs ne sont pas en temps constant, la table du bruit est recalculée et non reprise de FrodoKEM, rien n'a été testé contre les valeurs de référence, et il n'y a pas d'authentification. Pour un vrai usage, il faut ML-KEM, le standard du NIST.

Écrit avec l'aide de Claude (Anthropic).

## Licence

MIT, voir le fichier `LICENSE`.
