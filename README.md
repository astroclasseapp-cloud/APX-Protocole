# AKX protocol

AKX (Astroclasse Keys Exchange) est un projet expérimental d’échange de clés fondé sur des calculs avec du bruit. Le but est de comprendre comment deux machines peuvent obtenir une même clé secrète sans la transmettre directement.

## Le point de départ

Le premier schéma utilisait une valeur privée pour le PC (105), une pour le serveur (20) et un rapport public (4/21). La multiplication permettait de passer de l’une à l’autre :

105 × 4/21 = 20

Mais toute personne connaissant le rapport public pouvait faire le calcul inverse et retrouver le secret. Augmenter la taille des nombres ne changeait rien.

La version actuelle utilise des matrices et de petites erreurs ajoutées aux résultats. Elle s’appuie sur le problème LWE (Learning With Errors), étudié en cryptographie post-quantique. La difficulté dépend de l’ensemble des paramètres : ajouter du bruit à un calcul ne suffit pas à le rendre sûr.

L’explication détaillée est dans `Chiffrement AKX.pdf`.

## Fonctionnement

L’échange se déroule en quatre étapes :

1. Le PC crée une clé publique et conserve son secret.
2. Le serveur choisit une valeur aléatoire de 128 bits et l’encode dans une réponse calculée à partir de cette clé publique.
3. Le PC utilise son secret pour retrouver cette valeur par arrondi, puis refait les calculs du serveur pour vérifier la réponse.
4. Les deux machines dérivent une clé commune de 128 bits.

Si la vérification échoue, le PC utilise un secret de secours pour dériver une autre clé, sans renvoyer directement une erreur de déchiffrement.

AKX établit une clé commune. Il ne chiffre pas, à lui seul, les messages ou les fichiers.

## Le code

`Test.py` réalise un échange complet avec les paramètres suivants :

- dimension : n = 640 ;
- modulo : q = 32 768 ;
- paramètre du bruit : σ = 2,8 ;
- taille de la clé finale : 128 bits.

Les graines initiales sont tirées avec le module `secrets`. Des fonctions SHAKE servent ensuite à générer les matrices et à dériver les valeurs nécessaires à l’échange.

Le script :

- compare les clés obtenues par le PC et le serveur ;
- affiche les temps d’exécution et la taille des données échangées ;
- modifie une case de la réponse pour tester le rejet ;
- lance 300 échanges et compte les échecs ;
- essaie de retrouver un secret par force brute sur une version réduite à n = 4.

Ces essais permettent d’observer le fonctionnement du programme. Ils ne constituent pas une preuve de sécurité.

### Installation et lancement

Python et NumPy sont nécessaires.

    pip install numpy
    python Test.py

## Origine et limites

AKX est une adaptation pédagogique inspirée de FrodoKEM et des travaux sur LWE. Ce n’est pas une nouvelle construction cryptographique, ni une implémentation conforme au schéma de référence. En reprendre certains paramètres ne donne pas automatiquement les mêmes garanties.

Le code n’a pas fait l’objet d’un audit cryptographique indépendant et ne doit pas servir à protéger des données sensibles.

Plusieurs limites restent à traiter :

- les calculs ne sont pas garantis en temps constant ;
- la distribution du bruit est générée par une table recalculée ;
- l’implémentation n’a pas été vérifiée contre des vecteurs de test de référence ;
- l’identité du correspondant n’est pas authentifiée ;
- la gestion des sessions et la protection contre le rejeu ne sont pas incluses.

Le projet sert à apprendre, tester et documenter le mécanisme. Pour un usage réel, il faut utiliser des bibliothèques et des protocoles éprouvés plutôt que ce prototype.

Écrit avec l’aide de Claude (Anthropic).

## Licence

MIT, voir le fichier `LICENSE`.
