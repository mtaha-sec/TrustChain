# TrustChain — Autorité de certification et validateur X.509

Master CDSI, INSA Hauts-de-France / UPHF — Cryptographie avancée — Projet 4 (séances 2 et 3)

Binôme : **Nouamane LACHHAB** et **Mohamed Taha Aboumehdi Hassani**

**Résumé.** TrustChain est une petite infrastructure à clés publiques (PKI). Elle comprend une racine hors ligne, une autorité intermédiaire, des certificats serveur et client et une liste de révocation, ainsi qu'un validateur de chaîne X.509 écrit par le binôme. Le validateur est confronté à 10 certificats piégés et à `openssl verify`, puis utilisé dans un vrai serveur HTTPS avec authentification mutuelle.

Une attaque est démontrée : un attaquant qui possède un certificat final légitime fabrique un faux certificat `banque.example`. Un validateur qui oublie basicConstraints l'accepte dans 100 % des essais, le validateur corrigé dans 0 %.

Le code est validé par 46 tests `pytest`, un fichier par étape du socle. Toutes les sorties et captures de ce rapport proviennent d'une exécution sur la machine virtuelle `vm`, sous l'utilisateur `nouamane`.

**Sommaire**

1. Contexte et modèle de menace
2. Conception
3. Implémentation et tests
4. Attaque
5. Correction
6. Mesures
7. Limites et pistes
8. Répartition du travail et références

## 1. Contexte et modèle de menace

TLS n'authentifie un serveur que si le client vérifie correctement sa chaîne de certificats. TrustChain construit une petite autorité de certification et un validateur, puis montre qu'oublier un seul contrôle (basicConstraints) permet d'usurper n'importe quel site.

- **Ce que l'on protège** : l'identité du serveur (et du client en authentification mutuelle). La confidentialité de la session TLS en dépend.
- **Contre qui** : un attaquant actif sur le réseau (homme du milieu), qui peut intercepter et modifier le trafic.
- **Ce qu'il sait ou contrôle** : tous les certificats publics, et un certificat final légitime pour son propre domaine avec sa clé privée. Il peut fabriquer des certificats arbitraires.
- **Ce qu'il ne peut pas faire** : obtenir les clés privées des autorités, ou casser ECDSA P-256.
- **Hypothèse de confiance** : le certificat racine est installé de façon sûre chez les clients.

### 1.1 Biens à protéger

| Bien | Propriété attendue | Conséquence d'une violation |
| --- | --- | --- |
| Identité du serveur (`localhost`) | Authenticité : seul le détenteur de la clé privée peut se faire passer pour lui | Homme du milieu : vol d'identifiants, lecture et modification du trafic |
| Identité du client (`alice`) | Authenticité en authentification mutuelle | Accès non autorisé à un service réservé |
| Clé de la racine | Confidentialité absolue, jamais en ligne | Compromission de toute la hiérarchie |
| Clé de l'intermédiaire | Confidentialité | Émission de faux certificats jusqu'à sa révocation |
| État de révocation | Intégrité et fraîcheur de la CRL | Un certificat volé continue d'être accepté |

### 1.2 Capacités de l'attaquant

Le modèle retenu est celui de Dolev-Yao, restreint à la couche certificats : l'attaquant contrôle entièrement le réseau, mais pas les primitives cryptographiques.

| L'attaquant peut | L'attaquant ne peut pas |
| --- | --- |
| Intercepter, bloquer, rejouer et modifier tous les messages | Calculer un logarithme discret sur P-256 (forger une signature ECDSA) |
| Lire tous les certificats publics de la hiérarchie et la CRL | Trouver une collision SHA-256 |
| Obtenir légitimement un certificat final pour un domaine qu'il contrôle, avec sa clé privée | Lire les clés privées de la racine ou de l'intermédiaire |
| Fabriquer des certificats et des CRL arbitraires, signés avec ses propres clés | Modifier le magasin de confiance du client |

La capacité décisive est la troisième de la colonne de gauche. Obtenir un certificat pour son propre domaine ne demande qu'une validation de domaine auprès d'une autorité publique. L'attaquant dispose donc d'une clé de signature reconnue par la hiérarchie : toute la sécurité repose alors sur le fait que le validateur refuse que cette clé signe d'autres certificats.

### 1.3 Hors périmètre

- Les attaques sur les primitives elles-mêmes (canaux auxiliaires, nonces ECDSA biaisés), traitées par d'autres sujets du cours.
- La compromission de la machine du client ou du serveur.
- La délivrance frauduleuse d'un certificat par l'autorité elle-même. La transparence des certificats y répond (section 7).

## 2. Conception

La hiérarchie a deux niveaux : une racine hors ligne délègue à un intermédiaire, qui émet les certificats finaux et publie la CRL.

![Hiérarchie TrustChain](figures/hierarchie.png)

Lors d'une connexion, le serveur envoie son certificat suivi de celui de l'intermédiaire. Le client remonte la chaîne jusqu'à la racine qu'il possède déjà. En authentification mutuelle, le serveur fait la même vérification sur la chaîne du client.

| Choix | Valeur | Justification |
| --- | --- | --- |
| Signature | ECDSA P-256 | Environ 128 bits de sécurité, clés et signatures courtes (64 à 72 octets), largement supporté par TLS |
| Hachage | SHA-256 | Assorti à P-256, sans collision connue |
| Racine | 10 ans, pathLen=1, hors ligne | Ancre stable ; sa clé ne sert qu'à signer l'intermédiaire, ce qui limite son exposition |
| Intermédiaire | 3 ans, pathLen=0 | Peut être révoqué sans toucher à la racine ; ne peut pas créer de sous-autorité |
| Certificats finaux | 90 jours, CA=FALSE | Durée courte qui limite l'impact d'une clé volée ; CA=FALSE interdit de signer d'autres certificats |
| keyUsage | keyCertSign et cRLSign pour les autorités, digitalSignature pour les certificats finaux | Chaque clé ne sert qu'à son usage |
| subjectAltName | DNS `localhost` | Seul champ reconnu pour le nom d'hôte (RFC 6125) |
| Révocation | CRL valable 7 jours | Plus simple qu'OCSP ; republication régulière |

**Pourquoi ECDSA P-256 plutôt que RSA.** À sécurité équivalente (128 bits), RSA demande une clé de 3 072 bits et produit des signatures de 384 octets, contre 64 à 72 octets pour ECDSA P-256. Une chaîne de deux certificats ECDSA tient en moins de 900 octets (section 6), ce qui allège chaque poignée de main. Ed25519 aurait aussi convenu ; P-256 a été retenu parce qu'il est universellement accepté par les clients TLS et vu en séance 2.

**Numéros de série aléatoires.** Chaque certificat reçoit un numéro de série de 159 bits tiré au hasard (`x509.random_serial_number()`). Un numéro imprévisible empêche un attaquant de préparer à l'avance le contenu exact d'un certificat. C'est la parade aux attaques par collision de préfixe choisi qui ont visé MD5 en 2008.

### 2.1 Schéma des échanges

Le serveur et le client utilisent le module `ssl` de Python, qui s'appuie sur OpenSSL. TrustChain intervient en amont, en fabriquant les certificats, et en aval, en revalidant la chaîne reçue.

![Échanges TLS 1.3 avec authentification mutuelle](figures/echanges-mtls.png)

Dans TLS 1.3, le certificat du serveur et sa signature `CertificateVerify` sont chiffrés avec les clés issues de l'échange X25519. Un observateur passif ne voit donc pas quelle chaîne est présentée. Un homme du milieu actif peut en revanche substituer sa propre chaîne. Seule la validation côté client l'en empêche, et c'est exactement le contrôle que l'attaque de la section 4 contourne.

### 2.2 Format des certificats

| Champ X.509 v3 | Valeur dans TrustChain | Rôle pour la sécurité |
| --- | --- | --- |
| `serialNumber` | 159 bits aléatoires | Identifie le certificat dans la CRL ; imprévisible |
| `signature` | ecdsa-with-SHA256 | Algorithme utilisé par l'émetteur |
| `issuer` / `subject` | CN uniquement | Chaînage par nom entre certificat et émetteur |
| `validity` | notBefore = création − 1 min | La minute de marge absorbe un léger décalage d'horloge |
| `subjectPublicKeyInfo` | Clé publique P-256 | Clé certifiée |
| basicConstraints (critique) | CA=TRUE/FALSE, pathLen | Seul champ qui dit si la clé peut signer des certificats |
| keyUsage (critique) | keyCertSign, cRLSign ou digitalSignature | Usages autorisés de la clé |
| subjectAltName | DNS:localhost | Nom d'hôte vérifié par le client |
| subjectKeyIdentifier / authorityKeyIdentifier | Haché de la clé | Aide à construire la chaîne ; exigé par OpenSSL en mode strict |

La CRL contient le nom de l'émetteur, les dates `lastUpdate` et `nextUpdate` (7 jours), la liste des numéros de série révoqués avec leur date, et la signature de l'intermédiaire.

### 2.3 Algorithme de validation

Le validateur suit une version simplifiée de l'algorithme de la RFC 5280 (§6). Pour chaque certificat de la chaîne, du certificat final vers la racine :

1. Vérifier que la date courante est dans `[notBefore, notAfter]`.
2. Si ce n'est pas la racine, vérifier la signature avec la clé publique de l'émetteur, et que le champ `issuer` correspond au `subject` de l'émetteur.
3. Vérifier que l'émetteur porte `CA=TRUE`.
4. Vérifier que le nombre d'intermédiaires situés sous l'émetteur ne dépasse pas son `pathLen`.

Puis, sur le certificat final : vérifier que le nom d'hôte figure dans le subjectAltName, et que son numéro de série est absent d'une CRL correctement signée par son émetteur. Le validateur s'arrête à la première erreur et la nomme, ce qui rend chaque rejet explicable.

## 3. Implémentation et tests

### 3.1 Organisation du code

Le dépôt sépare la bibliothèque (`src/`), les démonstrations en ligne de commande (`scripts/`) et les tests automatiques (`tests/`). Il ne dépend que de `cryptography` et de `pytest`. Chaque étape du socle correspond à un module et à un fichier de tests.

| Fichier | Socle | Rôle |
| --- | --- | --- |
| `src/pki.py` | 1, 3 | `make_cert`, `make_crl`, `build` : génère la hiérarchie et la CRL dans `out/` |
| `src/validator.py` | 2, 3 | `validate(chain, root, hostname, crl)` et ses briques `signed_by`, `check_hostname`, `check_crl` |
| `src/traps.py` | 4 | Construit les 11 cas et interroge `openssl verify` |
| `src/tls.py` | 5 | Contextes `ssl` serveur et client, serveur HTTPS de démonstration |
| `src/attack.py` | Attaque | `forge()` : faux certificat signé par un certificat final |
| `scripts/*.py` | — | `run_traps`, `run_attack`, `https_demo`, `measure` : sorties lisibles |
| `tests/test_1_pki.py` à `test_6_attack.py` | 1 à 5, attaque | 46 tests `pytest` |

![Capture 1](captures/01-environnement.png)

*Capture 1 — Environnement d'exécution : utilisateur `nouamane` sur la machine `vm` (Ubuntu 24.04, Python 3.13, OpenSSL 3.0.13).*

### 3.2 Génération de la hiérarchie

`python src/pki.py` crée les cinq certificats, leurs clés privées (droits `0600`) et la CRL. Les chaînes `server-chain.pem` et `client-chain.pem` (certificat final suivi de l'intermédiaire) sont celles que le serveur et le client présentent en TLS. La racine n'est jamais envoyée : le client la possède déjà.

![Capture 2](captures/02-generation-pki.png)

*Capture 2 — Génération de la hiérarchie : CA et pathLen de chaque certificat, CRL émise par l'intermédiaire.*

Pour vérifier les extensions indépendamment de notre code, on les relit avec `openssl x509`. L'intermédiaire porte bien `CA:TRUE, pathlen:0` et keyUsage `Certificate Sign, CRL Sign`. Le certificat serveur porte `CA:FALSE`, keyUsage `Digital Signature` et `DNS:localhost`.

![Capture 3](captures/03-extensions-openssl.png)

*Capture 3 — Extensions relues par OpenSSL sur l'intermédiaire et sur le certificat serveur.*

### 3.3 Points délicats

- La longueur de chemin se compte en intermédiaires situés *sous* l'émetteur, certificat final exclu. Une erreur d'une unité suffit à accepter une sous-autorité illégale.
- Le nom d'hôte se lit uniquement dans le SAN, jamais dans le CN (RFC 6125).
- La CRL doit être signée par l'émetteur du certificat. Sinon, l'attaquant pourrait fournir sa propre liste vide.
- Avec `-x509_strict`, OpenSSL 3 exige les identifiants de clé (SKI et AKI) : sans eux, il rejette même un certificat valide.

* La signature ECDSA se vérifie sur `tbs_certificate_bytes`, la partie « à signer » du certificat, avec l'algorithme de hachage annoncé par le certificat lui-même. Vérifier la signature ne suffit pas : il faut aussi comparer le champ `issuer` au `subject` de l'émetteur.
* Les dates sont comparées en UTC avec des objets `datetime` conscients du fuseau (`not_valid_before_utc`). Mélanger des dates naïves et des dates UTC fausse la vérification d'une heure ou plus.
* En TLS 1.3, le refus d'un client sans certificat n'arrive pas pendant la poignée de main côté client. Il arrive à la première lecture, sous forme d'alerte `certificate required`. Le test correspondant accepte donc `ssl.SSLError` comme `URLError`.

### 3.4 Tests automatiques

La commande `python -m pytest` lance 46 tests, regroupés en un fichier par étape du socle. Une fixture de session génère une hiérarchie fraîche dans un dossier temporaire, de sorte que les tests ne dépendent jamais d'un ancien `out/`.

| Fichier | Tests | Ce qui est vérifié |
| --- | --- | --- |
| `test_1_pki.py` | 6 | Racine autosignée (pathLen=1), intermédiaire signé par la racine (pathLen=0), keyUsage selon le rôle, CA=FALSE et SAN des certificats finaux, durées (3 650, 1 095 et 90 jours), droits des clés privées |
| `test_2_validator.py` | 6 | Chaîne valide, signature invalide, date dépassée, émetteur non CA, pathLen dépassé, nom d'hôte par SAN uniquement |
| `test_3_crl.py` | 4 | CRL signée par l'intermédiaire, certificat révoqué rejeté, certificat sain accepté, CRL forgée par un tiers refusée |
| `test_4_traps.py` | 23 | Verdict de TrustChain sur les 11 cas, comparaison avec OpenSSL sur les 11 cas, présence d'au moins 10 pièges |
| `test_5_tls.py` | 3 | Client avec certificat accepté, client sans certificat refusé, mauvais nom d'hôte refusé |
| `test_6_attack.py` | 4 | Naïf accepte, corrigé refuse, OpenSSL refuse, taux sur 50 essais (50 contre 0) |

![Capture 4](captures/04-pytest.png)

*Capture 4 — Exécution de `python -m pytest` sur la VM : 46 tests réussis en 0,71 s.*

### 3.5 Banc de certificats piégés

Chaque piège isole une seule erreur, ce qui permet d'attribuer le rejet à un contrôle précis. Le validateur donne le verdict attendu dans les 11 cas ; OpenSSL 3.0.13 (celui de la VM) est d'accord dans 10 cas sur 11.

| Cas | Piège | Attendu | TrustChain | openssl verify |
| --- | --- | --- | --- | --- |
| 00 | Certificat valide (référence) | accepté | accepté | accepté |
| 01 | Certificat expiré | rejeté | rejeté | rejeté |
| 02 | Certificat pas encore valide | rejeté | rejeté | rejeté |
| 03 | Mauvais nom d'hôte | rejeté | rejeté | rejeté |
| 04 | Signature invalide | rejeté | rejeté | rejeté |
| 05 | Certificat révoqué | rejeté | rejeté | rejeté |
| 06 | Certificat final utilisé comme autorité | rejeté | rejeté | rejeté |
| 07 | Longueur de chemin dépassée | rejeté | rejeté | rejeté |
| 08 | Racine inconnue (autosigné) | rejeté | rejeté | rejeté |
| 09 | Intermédiaire expiré | rejeté | rejeté | rejeté |
| 10 | Nom seulement dans le CN | rejeté | rejeté | **accepté** |

Cas 10 : quand il n'y a pas de SAN, OpenSSL se rabat sur le CN. TrustChain applique la RFC 6125, comme les navigateurs actuels. Cette divergence dépend de la version d'OpenSSL : elle est observée avec OpenSSL 3.0.13 ; avec OpenSSL 4.x, qui ne se rabat plus sur le CN, les deux verdicts concordent (11 cas sur 11).

![Capture 5](captures/05-banc-de-test.png)

*Capture 5 — Banc de test : verdict attendu, verdict TrustChain, verdict OpenSSL et motif du rejet pour chaque cas.*

### 3.6 Usage réel : HTTPS et authentification mutuelle

`src/tls.py` construit deux contextes `ssl`. Le serveur charge `server-chain.pem`, fait confiance à la racine et exige un certificat client (`verify_mode = CERT_REQUIRED`). Le client, créé par `ssl.create_default_context(cafile=root.pem)`, vérifie la chaîne et le nom d'hôte, et présente `client-chain.pem`.

Pour montrer que le serveur fonctionne avec un client indépendant de notre code, on l'interroge aussi avec `curl`. Avec le certificat d'alice, la réponse est `Bonjour alice`. Sans certificat, la connexion est coupée par l'alerte TLS `certificate required`.

![Capture 6](captures/06-https-mtls.png)

*Capture 6 — Serveur HTTPS mTLS : client Python puis `curl`, avec et sans certificat client.*

## 4. Attaque

**Principe.** L'attaquant se sert de la clé de son certificat final légitime pour signer un faux certificat `banque.example`. Un validateur qui ne lit pas basicConstraints prend ce certificat final pour une autorité et accepte la chaîne.

**Déroulé pas à pas**

1. L'attaquant détient le certificat final `localhost` (CA=FALSE) et sa clé privée. Dans `tests.py`, il joue le rôle d'un certificat obtenu normalement auprès de la CA.
2. Il génère une nouvelle paire de clés et signe avec la clé de `localhost` un certificat dont le sujet et le SAN valent `banque.example`.
3. En homme du milieu, il présente la chaîne `banque.example → localhost → Intermédiaire` au client qui veut joindre `banque.example`.
4. Le validateur naïf vérifie les signatures, les dates et le nom : tout est correct, et la connexion est acceptée.

Le cœur de l'attaque tient en une ligne (`src/attack.py`) : un certificat est fabriqué au nom de la cible, avec la clé du certificat final comme clé de l'émetteur.

```python
def forge(leaf, leaf_key, target="banque.example"):
    return make_cert(target, new_key(), leaf, leaf_key, san=[target])
```

Rien n'empêche techniquement cette signature : une clé privée ECDSA signe n'importe quelles données. C'est le **destinataire** qui doit décider si cette clé avait le droit de signer un certificat.

**Preuve** (sortie de `python scripts/run_attack.py` puis de `openssl verify`, sur la VM)

![Capture 7](captures/07-attaque.png)

*Capture 7 — Attaque sur la VM : le validateur naïf accepte le faux `banque.example`, le validateur corrigé et `openssl verify` le refusent.*

**Conditions de réussite**

- Le validateur ignore basicConstraints (et donc aussi pathLen, qui fait partie de la même extension).
- L'attaquant possède un certificat final valide et sa clé privée. Un certificat de domaine bon marché suffit.
- Il est en position d'homme du milieu.
- Le validateur ne contrôle pas non plus keyUsage : sinon, l'absence de keyCertSign bloquerait aussi l'attaque.

Cette erreur a réellement existé dans Internet Explorer et CryptoAPI (2002) et dans iOS (CVE-2011-0228).

## 5. Correction

La correction tient en un contrôle dans `validate()`. Pour chaque maillon, l'émetteur doit porter `CA=TRUE`, et le nombre d'intermédiaires situés sous lui ne doit pas dépasser son pathLen :

```python
bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value
if not bc.ca:
    return False, f"l'émetteur n'est pas une CA : {issuer.subject.rfc4514_string()}"
if bc.path_length is not None and i > bc.path_length:
    return False, f"longueur de chemin dépassée : {issuer.subject.rfc4514_string()}"
```

**Pourquoi cela bloque l'attaque.** Le certificat `localhost` porte `CA=FALSE` et cette extension est couverte par la signature de l'intermédiaire. L'attaquant ne peut donc pas la modifier sans invalider son propre certificat. De plus, pathLen=0 sur l'intermédiaire interdit tout maillon supplémentaire sous lui.

**Vérification.** Sur 200 faux certificats générés (`measure.py`), 0 est accepté par le validateur corrigé, contre 200 par le validateur naïf. `openssl verify` rejette aussi la chaîne, avec `invalid CA certificate`.

**Ce que dit OpenSSL.** Sur la même chaîne, `openssl verify -x509_strict` (capture 7) relève quatre erreurs. Cela confirme indépendamment chacun des contrôles en jeu :

| Erreur OpenSSL | Profondeur | Contrôle correspondant dans TrustChain |
| --- | --- | --- |
| 79 `invalid CA certificate` | 1 (localhost) | basicConstraints : l'émetteur doit être CA=TRUE |
| 25 `path length constraint exceeded` | 2 (Intermediate) | pathLen=0 dépassé : un maillon de trop sous l'intermédiaire |
| 25 `path length constraint exceeded` | 3 (Root) | pathLen=1 dépassé |
| 32 `key usage does not include certificate signing` | 1 (localhost) | keyUsage : non contrôlé par TrustChain (section 7) |

La dernière ligne illustre la défense en profondeur : même un validateur qui oublierait basicConstraints serait sauvé s'il contrôlait keyUsage. Notre hiérarchie le permet, car les certificats finaux n'ont que `digitalSignature`.

**Test de non-régression.** L'attaque est rejouée à chaque exécution de `pytest` (`tests/test_6_attack.py`). Si quelqu'un supprimait le contrôle basicConstraints, le test `test_validateur_corrige_refuse` échouerait immédiatement.

```python
def test_validateur_corrige_refuse(pki):
    ok, why = validate(chain(pki), pki["root"], "banque.example")
    assert not ok and "CN=localhost" in why

def test_taux_de_reussite_sur_50_essais(pki):
    ...
    assert (naive, fixed) == (50, 0)
```

## 6. Mesures

Les certificats pèsent moins de 0,5 Ko, une validation prend 0,22 ms, et l'attaque réussit dans 100 % des cas contre le validateur naïf et dans 0 % contre le validateur corrigé.

### 6.1 Méthode

Le script `scripts/measure.py` est lancé sur la VM, sous l'utilisateur `nouamane`.

- **Tailles** : encodage DER de chaque objet, c'est-à-dire la taille réellement transmise dans TLS.
- **Temps** : chaque opération est chronométrée avec `time.perf_counter()` et répétée 200 à 1 000 fois. On retient la médiane, moins sensible que la moyenne aux interruptions du système, et on note le minimum et le maximum.
- **Coût de la CRL** : 7 CRL de 1 à 30 000 entrées aléatoires sont générées, et `validate()` est mesuré 200 fois avec chacune.
- **Taux de réussite** : 200 faux certificats `banque.example`, chacun avec une nouvelle clé, sont soumis aux deux validateurs.

Environnement : VM Ubuntu 24.04 à 2 cœurs virtuels, Python 3.13.18, `cryptography` 50.0.1, OpenSSL 3.0.13. Les temps absolus dépendent de la machine ; ce sont les rapports entre eux qui comptent.

![Capture 8](captures/08-mesures.png)

*Capture 8 — Sortie complète de `scripts/measure.py` sur la VM, dont sont tirés tous les chiffres de cette section.*

### 6.2 Résultats

| Objet | Taille DER (octets) |
| --- | --- |
| Certificat racine | 382 |
| Certificat intermédiaire | 423 |
| Certificat serveur | 434 |
| Certificat client | 407 |
| Chaîne envoyée par le serveur (serveur et intermédiaire) | 857 |
| CRL avec 1 entrée | 212 |
| Signature ECDSA | 71 |

| Opération | Médiane (ms) | Min (ms) | Max (ms) |
| --- | --- | --- | --- |
| Génération d'une clé P-256 | 0,011 | 0,011 | 0,933 |
| Émission d'un certificat | 0,084 | 0,081 | 2,476 |
| `validate()` sur la chaîne serveur | 0,217 | 0,206 | 1,294 |
| Poignée de main TLS 1.3 avec authentification mutuelle | 1,382 | 1,016 | 5,279 |

| Attaque (200 faux certificats) | Acceptés | Taux de réussite |
| --- | --- | --- |
| Validateur naïf | 200 | 100 % |
| Validateur corrigé | 0 | 0 % |

![Temps de validation selon la taille de la CRL](figures/crl-validation.png)

### 6.3 Interprétation

**Tailles.** La chaîne entière (857 octets) tient dans un seul paquet TCP (1 460 octets utiles). Avec RSA-3072, chaque signature pèserait 384 octets au lieu de 71, et la chaîne dépasserait 2 Ko.

**Coût de la validation.** `validate()` coûte 0,22 ms, environ six fois moins que la poignée de main complète (1,38 ms). Le contrôle basicConstraints, qui bloque l'attaque, n'est qu'une lecture d'extension : son coût est négligeable. Rien ne justifie donc de l'omettre pour des raisons de performance.

**Coût de la CRL.** La CRL grandit d'environ 39 octets par révocation. Jusqu'à 1 000 entrées, la validation reste sous la milliseconde. À 30 000 entrées, la CRL pèse 1,17 Mo et la validation prend 8,8 ms, soit six fois une poignée de main, sans compter le téléchargement de la liste. C'est ce qui a conduit à OCSP et aux certificats de courte durée. Le point à 10 000 entrées est le plus bruité (médiane 4,98 ms, minimum 2,99 ms), ce qui reflète le partage de la VM à 2 cœurs ; la tendance linéaire reste nette.

**Taux de réussite.** L'attaque est déterministe : elle ne dépend d'aucun hasard ni d'aucune faiblesse mathématique, seulement du contrôle oublié. D'où 100 % contre le validateur naïf et 0 % contre le validateur corrigé, sur 200 essais comme sur 50 dans les tests.

## 7. Limites et pistes

**Non traité**

- Le validateur reçoit une chaîne déjà ordonnée et ne reconstruit pas le chemin.
- Seul ECDSA est pris en charge, pas RSA.
- keyUsage, extendedKeyUsage, les extensions critiques inconnues et la fraîcheur de la CRL (`nextUpdate`) ne sont pas contrôlés.
- Seul le certificat final est vérifié dans la CRL. La révocation de l'intermédiaire nécessiterait une CRL publiée par la racine.
- La racine n'est « hors ligne » que par convention : sa clé est stockée sur disque, en clair.

**Avec plus de temps**

- Ajouter les contrôles keyUsage et extendedKeyUsage, qui forment une seconde ligne de défense contre l'attaque.
- Mettre en place un répondeur OCSP minimal, pour éviter des CRL volumineuses (voir les mesures).
- Construire un journal de transparence des certificats : arbre de Merkle et preuves d'inclusion.
- Monter une chaîne ML-DSA (post-quantique) et comparer les tailles avec ECDSA.

* Construire le chemin automatiquement à partir d'un ensemble de certificats non ordonnés, comme le fait un navigateur, avec plusieurs chemins candidats.
* Prendre en charge RSA (PKCS#1 v1.5 et PSS) et Ed25519, pour valider des chaînes réelles d'Internet.
* Ajouter l'agrafage OCSP (*OCSP stapling*) au serveur HTTPS, pour que le client n'ait plus à contacter l'autorité.

**Priorités.** Avec une semaine de plus, le binôme aurait d'abord ajouté keyUsage et extendedKeyUsage, puis le contrôle de `nextUpdate`. Ces deux ajouts ferment des failles réelles pour quelques lignes de code. OCSP et la transparence viendraient ensuite, car ils changent l'architecture.

## 8. Répartition du travail et références

Le binôme s'est réparti le travail par moitiés, en suivant la frontière naturelle du sujet : Nouamane a construit ce qui **émet** des certificats et les **utilise** en TLS, Taha ce qui les **vérifie** et les **attaque**. Chaque module a été relu par l'autre membre, et le modèle de menace ainsi que la conception ont été définis ensemble.

| Membre | Contribution | Commits |
| --- | --- | --- |
| Nouamane LACHHAB | Initialisation du dépôt ; hiérarchie, certificats finaux et CRL (`pki.py`, socles 1 et 3) ; tests de la hiérarchie et de la CRL ; serveur HTTPS et authentification mutuelle (`tls.py`, socle 5) et ses tests ; exécution sur la VM, captures et rédaction du rapport | 8 |
| Mohamed Taha Aboumehdi Hassani | Validateur : signatures, dates, basicConstraints, pathLen, nom d'hôte, révocation (`validator.py`, socles 2 et 3) ; mise en place de `pytest` et tests du validateur ; banc de 10 pièges et comparaison OpenSSL (socle 4) ; attaque `banque.example` ; script de mesures | 7 |

**Historique des commits**, du plus ancien au plus récent :

| # | Auteur | Message |
| --- | --- | --- |
| 1 | Nouamane | Initialisation du dépôt : README, dépendances, .gitignore |
| 2 | Nouamane | pki : racine hors ligne et autorité intermédiaire (P-256, SHA-256) |
| 3 | Nouamane | pki : certificats finaux serveur/client avec subjectAltName et chaînes TLS |
| 4 | Taha | validator : vérification des signatures et des dates |
| 5 | Taha | validator : basicConstraints et longueur de chemin |
| 6 | Nouamane | pki : CRL publiée et signée par l'intermédiaire |
| 7 | Taha | validator : nom d'hôte par subjectAltName et contrôle de révocation |
| 8 | Taha | tests : mise en place de pytest et tests du validateur (socle 2) |
| 9 | Nouamane | tests : hiérarchie, extensions et CRL (socles 1 et 3) |
| 10 | Taha | Banc de 10 certificats piégés comparé à openssl verify (socle 4) |
| 11 | Taha | Attaque basicConstraints : faux certificat banque.example signé par un certificat final |
| 12 | Nouamane | Serveur HTTPS local et authentification mutuelle du client (socle 5) |
| 13 | Nouamane | tests : HTTPS et mTLS, script run\_all.sh |
| 14 | Taha | Mesures : tailles, temps de validation, coût de la CRL, taux de réussite |
| 15 | Nouamane | Rapport technique, figures et captures d'exécution sur la VM |

*Capture 9 (dans le rapport en ligne) — `git log` et `git shortlog` dans le dépôt : 8 commits pour Nouamane, 7 pour Taha.*

**Références**

- Cours de Cryptographie avancée (M. Dehbi), séance 2 pour les signatures ECDSA et les certificats, séance 3 pour TLS ; sujet de projet n° 4, TrustChain.
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) : certificats X.509 et CRL, validation de chemin (§6).
- [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125) : vérification du nom d'hôte par le subjectAltName.
- [CVE-2011-0228](https://nvd.nist.gov/vuln/detail/CVE-2011-0228) : basicConstraints non vérifié dans iOS.
- M. Marlinspike, bulletin sur la validation de basicConstraints dans Internet Explorer, 2002.
- [Documentation de la bibliothèque `cryptography`, module X.509](https://cryptography.io/en/latest/x509/).
