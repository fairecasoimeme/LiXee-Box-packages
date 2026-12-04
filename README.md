# Paquets LiXee-Box

Catalogue des paquets installables depuis **Config > Modules** de la LiXee-Box (firmware 3.4 et plus).

Un paquet est un fichier JSON, sans code. Il apporte :
- des modèles d'appareils du réseau local (même format que `tp/ip.json` du firmware) ;
- des services Internet : la box crée un appareil virtuel dont les valeurs passent dans les règles, l'historique, MQTT, Matter et les assistants IA ;
- des réglages saisis à l'installation (clé d'API, position...) ;
- éventuellement l'activation d'un pilote intégré au firmware (`requires.driver`, par exemple `freebox`).

## Confiance

- La box télécharge `catalog.json`, un seul fichier qui contient l'index et sa signature (ECDSA P-256, SHA-256). Elle vérifie la signature avec la clé publique LiXee de son firmware. Un seul fichier, pour que l'index et la signature ne se désaccordent jamais dans le cache de GitHub.
- L'index donne le SHA-256 de chaque paquet. Un paquet téléchargé dont l'empreinte diffère est refusé.
- Les paquets publiés sont figés dans `dist/<id>-<version>.json` : une nouvelle version a une nouvelle adresse. Ne jamais modifier une version publiée ; le script refuse de la réécrire.
- L'index porte un numéro `seq`, croissant à chaque publication (le script le calcule). La box retient le plus grand numéro accepté et refuse un index plus ancien : un ancien catalogue signé ne peut pas être resservi. Elle refuse aussi d'installer une version plus ancienne que celle en place.
- Le firmware connaît deux clés publiques : la clé courante et une clé de secours gardée hors ligne, pour changer de clé sans mise à jour du firmware.
- Un paquet installé depuis un fichier n'est pas vérifié : la box l'affiche comme tel et montre ses permissions avant l'installation. Il ne peut pas remplacer un paquet vérifié du même nom (il faut d'abord le désinstaller).
- Un secret enregistré n'est repris par une nouvelle version que si ses destinations (`permissions.internet`, `lan`) sont les mêmes ; sinon il faut le saisir de nouveau.
- Un service Internet ne peut joindre que les hôtes déclarés dans `permissions.internet`, en HTTPS, avec vérification des certificats. Ces hôtes doivent être des noms publics : ni adresse IP, ni nom sans point, ni domaine local (`.local`, `.lan`, `.home`, `.box`...).
- Un modèle qui commande des appareils (`action`, mesure modifiable `set`) exige `permissions.control`.
- Les réglages ne peuvent pas contenir de caractères de contrôle (retour à la ligne...).

## Format

```jsonc
{
  "id": "meteo",                       // minuscules, chiffres, tirets ; fichier packages/<id>.json
  "name": "Météo", "version": "1.0.0", "author": "LiXee",
  "category": "web",                   // web | box | device
  "icon": "cloud-sun",                 // cloud-sun | wind | tree | stoplights | router | cloud | bolt | sun | plug | box | zendure (firmware 3.4 du 04/12 ou plus ; sinon box)
  "description": "...",
  "minFirmware": "3.4",
  "requires": { "modules": ["ip"], "driver": null },
  "permissions": { "internet": ["api.open-meteo.com"], "lan": false, "control": false },
  "settings": [ { "key": "lat", "label": "Latitude", "type": "number", "required": true } ],
                                       // type : text | number | secret (jamais renvoyé par l'API)
  "devices": [ { "model": "Meteo", "alias": "Météo" } ],   // services créés à l'installation
  "models": {
    "Meteo": [ { "http": { "base": "https://api.open-meteo.com", "interval": 900,
                           "poll": ["/v1/forecast?latitude={lat}&longitude={lon}&..."] },
                 "status": [ { "name": "Temperature", "cluster": "0402", "attribut": 0,
                               "json": "current.temperature_2m", "scale": 100, "coefficient": 0.01, "unit": "°C" } ],
                 "action": [] } ]
  }
}
```

- **Variables des URL :** `{clé}` d'un réglage (valeur encodée pour l'URL), `{date}` et `{date+N}` (AAAA-MM-JJ, heure locale), `{hour}` (0 à 23), `{hh}` et `{hh+N}` (00 à 23 ; firmware du 04/12/2026 ou plus). Les mêmes variables servent dans les chemins JSON (`result.watt_hours_day.{date}`).
- **`default`** d'une mesure : valeur prise quand le chemin manque dans une réponse lue (firmware du 04/12/2026 ou plus).
- **`attribution`** : `{"name": "Forecast.Solar", "url": "https://forecast.solar/"}`, lien affiché avec le paquet, quand le service l'exige (firmware du 04/12/2026 ou plus ; ignoré avant).
- **Valeurs :** mêmes règles que les modèles d'appareils IP du firmware (`json`, `scale`, `coefficient`, `map`, attributs ZCL standard pour être reconnu par Matter et l'énergie). Voir `IP_DEVICES.md` du firmware.
- **Quota :** un service à clé (`auth.token`, comme EcoWatt) ou déclaré `"quota": true` dans son bloc `http` n'est jamais relevé plus souvent que son intervalle (600 s ou plus), même après un redémarrage ou une réinstallation. Les autres services (données ouvertes) sont relevés dès l'installation et à chaque démarrage.
- **Intensité carbone en Matter :** une mesure `"cluster": "00A0", "attribut": 1` en gCO2/kWh est publiée dans le cluster Electrical Grid Conditions (firmware 3.4 et suivants).
- **Qualité de l'air en Matter :** des mesures en μg/m³ sur `042A` (PM2.5), `042D` (PM10), `0413` (NO2) ou `0415` (ozone), attribut 0, créent un capteur de qualité de l'air Matter. Son niveau vient d'une mesure `"cluster": "005B", "attribut": 0` : avec `"unit": "EAQI"`, c'est l'indice européen (0 à 100 et plus), sinon le niveau Matter (1 bon à 6 extrêmement mauvais). Sans cette mesure, le niveau est le pire des sous-indices européens des polluants. Écrire l'unité avec le μ grec (`μg/m³`), celle de Home Assistant.
- **Icône :** celle de la page Modules, reprise par les appareils créés par le paquet (fiches et listes d'appareils). Une icône inconnue du firmware s'affiche comme `box`.
- **Limites :** 8 modèles par paquet, 16 mesures et 8 actions par modèle, URL de relevé de 319 caractères, paquet de 48 Ko.

## Publier une version

1. Modifier ou ajouter `packages/<id>.json` (version augmentée).
2. Construire et signer l'index, avec la clé privée LiXee gardée hors du dépôt :
   ```
   python tools/build_index.py --key <chemin>/lixee_packages_private.pem
   ```
3. Commiter `packages/`, `dist/` et `catalog.json`.

Les paquets de la communauté arrivent par pull request (sans index). LiXee relit, signe l'index et publie.
