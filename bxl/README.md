- `mempool-config.json`: example settings of the backend. `DATABASE.SOCKET` can replace the TCP connection.
- `pools-v2.json`: the pools and the text they leave in their blocks. Restart the backend after a change.
- `serveur.mjs PAGES [port] [backend] [bridge]`: serves the pages and passes the API calls and the websocket on. It only listens on 127.0.0.1.

## Surveillance du minage

Les fichiers de cette branche s’utilisent avec le nœud BXL corrigé. Les versions antérieures n’exposent pas les champs `previous`, `pool_id` et `work_hex` de `getblocks`. Le service échoue explicitement si ces champs manquent. Il ne consulte que les RPC locaux du réseau principal. Il ne charge aucune clé de portefeuille.

### Essai local

Depuis ce dossier, avec Python 3.10+ et un nœud synchronisé, exécuter les commandes suivantes.

```sh
python3 -B -m unittest -v test_watch
python3 watch.py --state "$HOME/.local/state/bxl-watch"
export BXL_MONITOR_FILE="$HOME/.local/state/bxl-watch/status.json"
node serveur.mjs ../frontend/dist/mempool/browser
```

Ouvrir `http://127.0.0.1:3392/monitoring.html`. Pour le seul tableau, un dossier vide peut remplacer le répertoire Angular dans cette commande. Conserver la base SQLite et le répertoire d’état en dehors du répertoire web. Seul le fichier agrégé est destiné au public. Le lien dans l’application complète requiert de reconstruire le frontend. Pour actualiser les libellés historiques, sauvegarder la base MariaDB, reconstruire et redémarrer le backend avec `pools-v2.json` local. Le libellé partagé conserve l’URL `bdlxs`. Tester la migration sur une copie de la base avant toute bascule.

### Service permanent

Créer un compte système et un groupe `bxl-watch` sans accès interactif. Installer `watch.py` dans `/opt/bxl/` en lecture seule et les deux unités dans `/etc/systemd/system/`. Le processus web doit pouvoir lire `/var/lib/bxl-watch/status.json` et recevoir ce chemin dans `BXL_MONITOR_FILE`. Vérifier les unités avec `systemd-analyze verify`, puis sur le serveur de test lancer `systemctl daemon-reload` et `systemctl enable --now bxl-watch.timer`. Examiner `journalctl -u bxl-watch.service` et contrôler le premier relevé. Un cycle se déclenche une minute après la fin du précédent. En cas d’arrêt, le tableau signale un relevé de plus de trois minutes. Le premier chargement peut être plus long.

Les alertes vont dans le journal local et le tableau. Relier le journal au dispositif d’astreinte du site. Surveiller séparément l’absence de relevés. Pour arrêter le service, désactiver le minuteur, arrêter le service et retirer la variable du serveur web. Conserver les données de diagnostic.

### Témoins et preuves de publication

- Sur des hôtes de confiance, maintenir des tunnels privés vers des nœuds exploités indépendamment. Les extrémités locales doivent écouter uniquement sur 127.0.0.1. Ajouter par exemple `--witness 39746 --witness 39756` à la commande du service via une surcharge systemd de `ExecStart`. Ne jamais ouvrir le RPC à Internet. Chaque témoin est comparé à la hauteur commune. Une différence temporaire peut venir d’une course entre deux blocs. Un témoin désynchronisé ne compte pas comme concordant.
- L’opérateur volontaire utilise `--manifest nord-2` avec le même `BDL_POOL_ID` sur son nœud. Publier uniquement le fichier généré `bxl-pool.json` sur son propre domaine HTTPS à `/.well-known/bxl-pool.json`. Le manifeste reprend au plus les vingt dernières empreintes par algorithme, sans identité de mineur. Un relevé trop espacé peut manquer des blocs.
- L’observateur peut fournir `--domains /etc/bxl/domains.json`. Exemple de contenu à remplacer après validation manuelle du domaine propriétaire.

```json
{"nord-2":"pool.example.org"}
```

Seuls les domaines administrativement approuvés sont contactés. Le contrôle utilise HTTPS, sans redirection. Une concordance signifie que le domaine a revendiqué exactement ce bloc et que sa marque correspond. L’observation reste dans le cache pendant la fenêtre de conservation. Elle ne prouve ni l’origine physique du travail ni le contrôle exclusif d’un identifiant. Les blocs anciens avec un marqueur générique restent non attribués. Le classement du tableau utilise les identifiants déclarés même sans domaine.

### Interprétation et réponse

- Sur 24 h, 7 j et 30 j, le tableau somme le travail estimé par bloc séparément pour SHA-256d et RandomX. Les parts incluent le travail non attribué au dénominateur. BXL départage ses branches avec le travail SHA-256d uniquement. Le service utilise les heures des blocs. Une fenêtre partielle est signalée. Le cache garde environ 31 jours.
- À partir de 30 blocs par algorithme et période, les seuils de surveillance par marque sont 30 %, 40 % et 50 %. L’agrégat anonyme ne représente pas un opérateur unique. Une hausse au-delà du double de la moyenne des observations de 10 à 60 minutes auparavant déclenche une alerte après dix mesures de référence. Un retard supérieur à 15 minutes ou dix intervalles cibles, selon le plus long, est signalé.
- En cas d’alerte, comparer les témoins, vérifier les horloges, la connectivité et les pointes des branches. Suspendre les gros règlements si la divergence persiste. Relancer les paiements après accord des nœuds et vérification de la finalité locale. Aucun bannissement, transfert de fonds ou changement de branche automatique. Une protection durable demande plusieurs opérateurs indépendants.
- Le moniteur mémorise la dernière empreinte finalisée observée. S’il constate que la chaîne ne contient plus ce bloc, il conserve le point de contrôle, indique une alerte critique et quitte avec le code 2. Vérifier la synchronisation, les témoins et les journaux avant toute décision. Ne pas effacer l’état pour faire disparaître l’alerte. Cette protection est locale à l’observateur.
- Au-delà de 50 identifiants par fenêtre, le tableau regroupe les petites parts dans « Autres ». La part non attribuée reste visible séparément.
