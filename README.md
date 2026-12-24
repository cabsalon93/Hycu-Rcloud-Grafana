# Exporter Prometheus pour HYCU R-Cloud

Supervisez HYCU R-Cloud dans Prometheus et Grafana : conformité des entités
protégées, sauvegardes du jour, tâches en cours, espace des cibles de sauvegarde, et
alertes quand quelque chose ne va pas.

```
API R-Cloud  ──HTTPS──▶  exporter (:9878/metrics)  ◀──scrape──  Prometheus  ──▶  Grafana / alertes
```

L'exporter interroge l'API R-Cloud de votre compte toutes les 10 minutes et
publie le résultat au format Prometheus.

- Un seul fichier Python (3.8+), **aucune dépendance** à installer.
- **Lecture seule** : il ne modifie rien chez HYCU et ne lance aucune sauvegarde.
- La clé API est lue dans une variable d'environnement, jamais en ligne de commande.

## Démarrage rapide

```bash
export RCLOUD_ACCOUNT_ID=...        # identifiant du compte R-Cloud
export RCLOUD_API_KEY=id:secret     # clé API créée dans le portail R-Cloud
python3 hycu_rcloud_exporter.py
```

Dans un autre terminal, après la première collecte (quelques minutes sur un grand compte) :

```bash
curl -s http://localhost:9878/metrics | grep -v '^#'
```

`hycu_rcloud_up 1` signifie que l'exporter lit bien vos données.

Pour une installation complète (service systemd, Prometheus, alertes, Grafana),
suivez le guide pas à pas : **[guide_deploiement.html](guide_deploiement.html)**.
Téléchargez le fichier et ouvrez-le dans un navigateur ; GitHub n'affiche que son
code source.

## Contenu du dossier

| Fichier | Rôle |
|---|---|
| `hycu_rcloud_exporter.py` | L'exporter |
| `test_hycu_rcloud_exporter.py` | Tests hors ligne (`python3 -m unittest`) |
| `hycu-rcloud-exporter.env.example` | Modèle de configuration (compte et clé API) |
| `hycu-rcloud-exporter.service` | Service systemd |
| `prometheus_scrape.yml` | Bloc à ajouter dans `prometheus.yml` |
| `hycu_rcloud_alerts.yml` | Huit règles d'alerte Prometheus |
| `grafana_dashboard.json` | Tableau de bord Grafana à importer, en français |
| `grafana_dashboard-en.json` | Le même tableau de bord, en anglais |
| `guide_deploiement.html` | Guide de déploiement pour débutant, en français |

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `RCLOUD_ACCOUNT_ID` | obligatoire | Identifiant du compte R-Cloud |
| `RCLOUD_API_KEY` | obligatoire | Clé API du portail R-Cloud, au format `id:secret` |
| `RCLOUD_INTERVAL` | `600` | Secondes entre deux collectes chez R-Cloud |
| `RCLOUD_TIMEOUT` | `180` | Délai maximal par appel API, en secondes |
| `EXPORTER_ADDR` | `0.0.0.0` | Adresse d'écoute |
| `EXPORTER_PORT` | `9878` | Port d'écoute |

La collecte tourne en tâche de fond : `/metrics` renvoie toujours le dernier
résultat, donc la lecture par Prometheus est instantanée même sur un grand compte.
Tant que la première collecte n'est pas terminée, `/metrics` répond 503.

Le port par défaut (9878) diffère de celui de l'exporter HYCU for Microsoft 365
(9877) : les deux peuvent tourner sur le même serveur.

## Comment l'exporter parle à R-Cloud

1. **Jeton** : la clé API est échangée contre un jeton d'accès
   (`POST https://authentication.r-cloud.hycu.com/api/v2/authentication/token`,
   clé en HTTP Basic, `grant_type=client_credentials`). Le jeton est réutilisé
   jusqu'à 2 minutes avant son expiration.
2. **Manager** : l'adresse de l'API du compte est lue dans le registre
   (`GET https://registry.r-cloud.hycu.com/api/v2/customerAccounts/{compte}/manager`).
   Elle doit être en HTTPS, sinon l'exporter refuse d'y envoyer le jeton.
3. **Données**, sur `{manager}/api/v2/`, avec `pageSize` et `pageNumber` :
   - `sourceConfiguration/protectionSets` : les protection sets ;
   - `protectionSets/{id}/vms`, `/buckets`, `/saas` : les entités ;
   - `dashboards/backups`, `/tasks`, `/events`, `/targets` : les statistiques.

## Métriques

| Métrique | Labels | Signification |
|---|---|---|
| `hycu_rcloud_up` | | 1 si la dernière collecte a réussi |
| `hycu_rcloud_auth_up` | | 1 si la clé API a été acceptée |
| `hycu_rcloud_last_success_timestamp_seconds` | | Date de la dernière collecte réussie |
| `hycu_rcloud_collect_duration_seconds` | | Durée de la dernière collecte |
| `hycu_rcloud_protection_sets` | | Nombre de protection sets |
| `hycu_rcloud_entities` | `protection_set`, `type`, `service`, `compliance` | Entités du périmètre de conformité |
| `hycu_rcloud_entity_non_compliant` | `protection_set`, `type`, `service`, `name`, `policy` | Une ligne par entité non conforme (200 au plus) |
| `hycu_rcloud_entities_non_compliant_unnamed` | | Entités non conformes au-delà des 200 nommées |
| `hycu_rcloud_entities_protection` | `protection_set`, `type`, `service`, `protection` | Entités de chaque source : protégées, exclues ou non protégées |
| `hycu_rcloud_entities_out_of_scope` | `protection_set`, `type`, `reason` | Entités non comptées dans la conformité |
| `hycu_rcloud_backups_today` | `result` | Sauvegardes du jour |
| `hycu_rcloud_tasks_7d` | `result` | Tâches des 7 derniers jours |
| `hycu_rcloud_tasks_in_progress` | | Tâches en cours d'exécution |
| `hycu_rcloud_events_7d` | `result` | Événements des 7 derniers jours |
| `hycu_rcloud_target_used_bytes` | `target` | Espace utilisé d'une cible de sauvegarde |
| `hycu_rcloud_target_free_bytes` | `target` | Espace libre d'une cible de sauvegarde |
| `hycu_rcloud_target_accessible` | `target` | 1 si R-Cloud accède à la cible, 0 sinon |
| `hycu_rcloud_dashboard_errors` | | Statistiques R-Cloud illisibles à la dernière collecte |

- `type` : `vm`, `bucket`, `saas`. Pour le SaaS, `service` est l'application telle
  que R-Cloud la nomme (par exemple `Microsoft M365 Teams`) ; sinon il reprend le type.
- `compliance` : `compliant` (vert), `warning` (jaune), `non_compliant` (rouge),
  `not_evaluated` (gris ou non renseigné).
- `protection` : `protected`, `excluded` (politique *exclude*, donc volontairement
  non sauvegardée) ou `unprotected`. Le total est celui de l'écran *Sources* de
  R-Cloud : toutes les entités d'une source sauf les sources supprimées. La somme
  des trois états est le total de la source.
- `reason` : `excluded` (politique *exclude*), `deleted` (source supprimée,
  sauvegardes conservées), `no_policy` (découverte, sans politique).
- `result` : `success`, `warning`, `failed`.

Comme dans la console R-Cloud, le taux de conformité ne porte que sur les entités
protégées ou auxquelles une politique est affectée. Une entité avec une politique
mais jamais sauvegardée compte donc comme non conforme.

Le nom d'une entité SaaS non conforme est celui que R-Cloud affiche (par exemple
une adresse e-mail), pas son identifiant technique.

Quand une collecte échoue, seules les quatre premières métriques sont exposées
(`hycu_rcloud_up 0`) : pas de vieilles valeurs présentées comme actuelles.

## Alertes fournies

| Alerte | Se déclenche quand… |
|---|---|
| `HycuRcloudExporterDown` | l'exporter ne répond plus |
| `HycuRcloudAuthFailed` | la clé API est refusée, ou l'authentification est injoignable |
| `HycuRcloudCollectFailed` | la clé est acceptée mais la collecte échoue |
| `HycuRcloudEntityNonCompliant` | une entité n'est pas conforme (nom et politique dans l'alerte) |
| `HycuRcloudComplianceLow` | la conformité d'un protection set passe sous 90 % |
| `HycuRcloudBackupsFailedToday` | au moins une sauvegarde a échoué aujourd'hui |
| `HycuRcloudTargetAlmostFull` | une cible a moins de 10 % d'espace libre |
| `HycuRcloudTargetInaccessible` | R-Cloud n'accède plus à une cible de sauvegarde |

## Tableau de bord Grafana

`grafana_dashboard.json` s'importe par **Dashboards → New → Import**. Il est
organisé en six sections repliables :

| Section | Contenu |
|---|---|
| Vue d'ensemble | Sept indicateurs : collecte, taux de conformité, entités non conformes, entités non protégées, sauvegardes en échec du jour, cible la plus remplie, ancienneté de la dernière collecte |
| Protection par source | Pour chaque source : nombre total d'entités, protégées, exclues et non protégées |
| Conformité | Taux par service, répartition et évolution des entités non conformes, liste filtrable de ces entités, taux par protection set, entités hors périmètre |
| Activité | Sauvegardes du jour, tâches des 7 derniers jours et tâches en cours |
| Cibles de sauvegarde | Remplissage de chaque cible et espace utilisé dans le temps |
| Santé de la collecte | Protection sets, entités suivies, durée de la collecte |

`grafana_dashboard-en.json` est le même tableau de bord en anglais (*HYCU R-Cloud
(EN)*) : mêmes panneaux et mêmes requêtes, seuls les textes changent. Les deux
peuvent être importés dans le même Grafana.

## Fréquence de rafraîchissement

| Étape | Fréquence par défaut | Réglage |
|---|---|---|
| L'exporter interroge R-Cloud | toutes les 10 minutes | `RCLOUD_INTERVAL` |
| Prometheus lit l'exporter | toutes les minutes | `scrape_interval` dans `prometheus.yml` |
| Grafana recharge le tableau de bord | toutes les 5 minutes | liste *Refresh* du tableau de bord |

L'indicateur « Dernière collecte réussie » oscille donc normalement entre 0 et
11 minutes environ. Il passe à l'orange au-delà de 30 minutes : l'exporter ne
collecte alors plus, et son journal dit pourquoi.

Gardez `scrape_interval` sous 5 minutes : au-delà, Prometheus considère les
valeurs comme périmées entre deux lectures et Grafana affiche des trous.

## Limites connues

- **Validé sur un seul compte réel**, qui ne protège que du SaaS Microsoft 365
  (environ 15 000 entités, collecte en 20 secondes). Les totaux de conformité y
  recoupent ceux du tableau de bord R-Cloud. Les machines virtuelles et les
  buckets n'ont pas pu être vérifiés sur des données réelles.
- Un exporter par compte R-Cloud. Pour plusieurs comptes, lancer plusieurs
  instances sur des ports différents.
- Les applications (`protectionSets/{id}/applications`) ne sont pas collectées :
  elles sont hors du périmètre de conformité de R-Cloud.
- Les sauvegardes « du jour » sont celles que R-Cloud calcule ; l'heure à
  laquelle elles repartent de zéro dépend de R-Cloud.
- Les tâches et les événements ne sont exposés que cumulés sur 7 jours. R-Cloud
  les renvoie par tranches glissantes dont la plus récente se vide par à-coups :
  elle ne peut pas servir de compteur « du jour ».
- L'âge de la dernière sauvegarde de chaque entité n'est pas exposé.
- Le guide de déploiement suppose un serveur Linux avec systemd.
