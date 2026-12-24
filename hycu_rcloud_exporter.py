#!/usr/bin/env python3
"""
hycu_rcloud_exporter.py - Exporter Prometheus pour HYCU R-Cloud.

Interroge l'API R-Cloud d'un compte en tâche de fond et expose sur /metrics, au
format texte Prometheus : la conformité des entités protégées (VM, buckets,
SaaS) par protection set, les sauvegardes du jour, les tâches et événements
des 7 derniers jours, et l'occupation des cibles de sauvegarde.
Aucune dépendance : bibliothèque standard uniquement (Python 3.8+).

La collecte tourne toutes les RCLOUD_INTERVAL secondes, indépendamment des
scrapes : sur un grand compte elle dure plusieurs minutes, bien plus que le
scrape_timeout de Prometheus. /metrics renvoie toujours le dernier résultat.

Configuration (variables d'environnement, jamais en ligne de commande pour ne
pas exposer la clé dans `ps`) :
    RCLOUD_ACCOUNT_ID   identifiant du compte R-Cloud            (obligatoire)
    RCLOUD_API_KEY      clé API du portail R-Cloud, id:secret    (obligatoire)
    RCLOUD_INTERVAL     secondes entre deux collectes            (défaut 600)
    RCLOUD_TIMEOUT      timeout par appel API, secondes          (défaut 180)
    EXPORTER_ADDR       adresse d'écoute                         (défaut 0.0.0.0)
    EXPORTER_PORT       port d'écoute                            (défaut 9878)
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUTH_URL = "https://authentication.r-cloud.hycu.com/api/v2/authentication/token"
REGISTRY_URL = "https://registry.r-cloud.hycu.com/api/v2/customerAccounts/{}/manager"
PAGE_SIZE = 1000
MAX_PAGES = 1000  # garde-fou si l'API ignorait pageNumber : 1 million d'objets, puis erreur plutôt que boucle infinie
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}
RETRIES = 4
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
TOKEN_MARGIN = 120  # le jeton est renouvelé 2 minutes avant son expiration

# Type d'entité -> liste de l'API sous protectionSets/{uuid}/
ENTITY_LISTS = {"vm": "vms", "bucket": "buckets", "saas": "saas"}
# Couleur de conformité renvoyée par R-Cloud -> libellé exposé. Le reste (GREY, UNDEFINED, vide) = not_evaluated.
COMPLIANCE = {"GREEN": "compliant", "YELLOW": "warning", "RED": "non_compliant"}
COMPLIANCES = ("compliant", "warning", "non_compliant", "not_evaluated")
# Statistiques des tableaux de bord R-Cloud : libellé exposé -> champ de l'API (un tableau de 7 valeurs).
RESULT_FIELDS = {"failed": "failedCount", "warning": "warningCount", "success": "successCount"}
# shortcut: au plus 200 entités non conformes nommées (le compteur, lui, reste exact) pour borner
# le nombre de séries Prometheus ; relever si un compte dépasse durablement ce nombre.
MAX_NAMED = 200

log = logging.getLogger("hycu_rcloud_exporter")


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


# --- Appels HTTP ---------------------------------------------------------------

def http_json(url: str, headers: dict, data: bytes | None = None, timeout: int = 180):
    """Requête HTTPS (TLS vérifié) -> JSON décodé. Relance sur réseau, timeout et HTTP 408/429/5xx."""
    what = urllib.parse.urlsplit(url).path  # jamais la query ni les en-têtes dans les messages d'erreur
    for attempt in range(RETRIES + 1):
        wait = 2 * (attempt + 1)
        try:
            req = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
            return json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            if e.code not in RETRY_STATUSES or attempt == RETRIES:
                raise ApiError(f"{what} : HTTP {e.code}", e.code) from None
            retry_after = e.headers.get("Retry-After", "") if e.headers else ""
            if retry_after.isdigit():  # R-Cloud limite les rafales (429) et dit combien attendre
                wait = min(int(retry_after), 60)
        except (urllib.error.URLError, OSError) as e:
            if attempt == RETRIES:
                raise ApiError(f"{what} : {e}") from None
        except ValueError:
            raise ApiError(f"{what} : réponse JSON illisible") from None
        time.sleep(wait)


def jwt_expiry(token: str):
    """Date d'expiration (epoch) d'un jeton JWT, ou None s'il n'est pas lisible."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except Exception:
        return None


def find_key(data, *keys):
    """Première valeur trouvée sous une de ces clés, à la racine, dans items[0] ou dans data/result/response."""
    if not isinstance(data, dict):
        return None
    places = [data] + (data.get("items") or [])[:1] + [data.get(k) for k in ("data", "result", "response")]
    for place in places:
        if isinstance(place, dict):
            for k in keys:
                if place.get(k):
                    return place[k]
    return None


class RCloud:
    """Session R-Cloud : échange la clé API contre un jeton, trouve l'URL du manager, fait les GET."""

    def __init__(self, account_id: str, api_key: str, timeout: int):
        self.account_id, self.api_key, self.timeout = account_id, api_key, timeout
        self._token, self._token_until, self._manager = None, 0.0, None

    def token(self) -> str:
        if self._token and time.time() < self._token_until:
            return self._token
        # Clé API = identifiants OAuth2 « client credentials », envoyés en HTTP Basic (id:secret).
        # Une clé sans ':' est un identifiant au secret vide.
        key = self.api_key if ":" in self.api_key else self.api_key + ":"
        basic = base64.b64encode(key.encode()).decode()
        body = http_json(AUTH_URL, {"Authorization": f"Basic {basic}", "Accept": "application/json",
                                    "Content-Type": "application/x-www-form-urlencoded"},
                         data=b"grant_type=client_credentials", timeout=self.timeout)
        token = find_key(body, "access_token", "accessToken", "token")
        if not isinstance(token, str):
            raise ApiError("authentification R-Cloud : réponse sans access_token")
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        self._token = token
        self._token_until = (jwt_expiry(token) or time.time() + 1800) - TOKEN_MARGIN
        return token

    def manager(self) -> str:
        if not self._manager:
            data = http_json(REGISTRY_URL.format(self.account_id), {"Accept": "application/json"},
                             timeout=self.timeout)
            url = find_key(data, "endpointURL", "endpointUrl", "managerUrl", "url")
            # Le jeton sera envoyé à cette adresse : on refuse tout ce qui n'est pas du HTTPS.
            if not isinstance(url, str) or not url.startswith("https://"):
                raise ApiError("registre R-Cloud : URL du manager absente ou non HTTPS")
            self._manager = url.rstrip("/")
            log.info("Manager R-Cloud : %s", self._manager)
        return self._manager

    def get(self, path: str, params: dict | None = None):
        url = f"{self.manager()}/api/v2/{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")
        try:
            return http_json(url, {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"},
                             timeout=self.timeout)
        except ApiError as e:
            if e.status == 401:
                self._token = None  # jeton refusé : nouvel échange de la clé à la prochaine collecte
            raise


# --- Lecture des réponses --------------------------------------------------------

def rows(data) -> list:
    """Lignes d'une réponse R-Cloud : {items: [...]}, {entities: [...]}, {data: {items: [...]}} ou liste brute."""
    if isinstance(data, dict):
        data = next((data[k] for k in ("items", "entities", "data") if data.get(k)), [])
        if isinstance(data, dict):
            data = data.get("items") or []
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def list_all(get, path: str) -> list:
    """Toutes les pages d'une liste (pageSize / pageNumber)."""
    out = []
    for page in range(1, MAX_PAGES + 1):
        chunk = rows(get(path, {"pageSize": PAGE_SIZE, "pageNumber": page}))
        out += chunk
        if len(chunk) < PAGE_SIZE:
            return out
    raise ApiError(f"/api/v2/{path} : plus de {MAX_PAGES} pages, pagination anormale")


def first(item: dict, *keys) -> str:
    for k in keys:
        if item.get(k) not in (None, ""):
            return str(item[k]).strip()
    return ""


def num(v) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def classify(entity: dict) -> str:
    """Conformité d'une entité, ou la raison pour laquelle elle sort du périmètre.

    Même règle que la console R-Cloud : le taux de conformité ne porte que sur les entités protégées ou
    auxquelles une politique est affectée. Sont hors périmètre : la politique « exclude », les sources
    supprimées dont les sauvegardes sont conservées, et les entités découvertes sans politique.
    """
    protection = first(entity, "protection", "protectionStatus").upper()
    policy = first(entity, "policyName")
    if protection == "PROTECTED_DELETED":
        return "deleted"
    if policy.lower() == "exclude" or protection == "EXCLUDED":
        return "excluded"
    protected = protection.startswith("PROTECTED") or protection == "PARTIALLY_PROTECTED" or entity.get("hasBackups") is True
    if not protected and not (policy or first(entity, "policyUuid")):
        return "no_policy"
    color = first(entity, "compliancy", "compliancyStatus", "complianceStatus", "compliance").upper()
    return COMPLIANCE.get(color, "not_evaluated")


# --- Collecte ---------------------------------------------------------------------

def collect(get) -> list:
    """Interroge l'API et renvoie les familles de métriques : (nom, type, aide, [(labels, valeur)])."""
    psets = list_all(get, "sourceConfiguration/protectionSets")
    in_scope, out_of_scope, protection, named, non_compliant = {}, {}, {}, [], 0

    for ps in psets:
        ps_uuid = first(ps, "uuid")
        if not ps_uuid:
            continue
        ps_name = first(ps, "name", "Name") or ps_uuid
        quoted = urllib.parse.quote(ps_uuid, safe="")
        for kind, route in ENTITY_LISTS.items():
            for e in list_all(get, f"protectionSets/{quoted}/{route}"):
                # Pour le SaaS, l'API décrit l'application dans l'objet « saas » : son nom lisible
                # (« Microsoft M365 Teams ») et le nom affiché de l'entité.
                saas = e.get("saas") if isinstance(e.get("saas"), dict) else {}
                service = first(saas, "sourceDisplayType", "type")
                key = (ps_name, kind, service or kind)
                # Même total que l'écran « Sources » de R-Cloud : toutes les entités de la source sauf les
                # sources supprimées. Les entités volontairement exclues (politique « exclude ») sont comptées
                # à part : les ranger avec les non protégées les ferait passer pour un défaut de protection.
                status = first(e, "protection", "protectionStatus").upper()
                if status != "PROTECTED_DELETED":
                    counts = protection.setdefault(key, {"protected": 0, "excluded": 0, "unprotected": 0})
                    if status in ("PROTECTED", "PARTIALLY_PROTECTED"):
                        counts["protected"] += 1
                    elif status == "EXCLUDED" or first(e, "policyName").lower() == "exclude":
                        counts["excluded"] += 1
                    else:
                        counts["unprotected"] += 1
                state = classify(e)
                if state in COMPLIANCES:
                    in_scope.setdefault(key, dict.fromkeys(COMPLIANCES, 0))[state] += 1
                    if state == "non_compliant":
                        non_compliant += 1
                        if len(named) < MAX_NAMED:
                            context = saas.get("displayContext") if isinstance(saas.get("displayContext"), dict) else {}
                            name = first(context, "displayName") or first(e, "name", "vmName", "displayName", "uuid") or "?"
                            named.append({"protection_set": ps_name, "type": kind, "service": service or kind,
                                          "name": name, "policy": first(e, "policyName")})
                else:
                    reasons = out_of_scope.setdefault((ps_name, kind), {"excluded": 0, "deleted": 0, "no_policy": 0})
                    reasons[state] += 1

    families = [
        ("hycu_rcloud_protection_sets", "gauge", "Nombre de protection sets du compte.", [({}, len(psets))]),
        ("hycu_rcloud_entities", "gauge",
         "Entités du périmètre de conformité (protégées ou avec une politique), par état de conformité.",
         [({"protection_set": p, "type": t, "service": s, "compliance": c}, n)
          for (p, t, s), counts in in_scope.items() for c, n in counts.items()]),
        ("hycu_rcloud_entities_protection", "gauge",
         "Entités de chaque source : protégées, exclues ou non protégées (hors sources supprimées). "
         "Leur somme est le total de la source.",
         [({"protection_set": p, "type": t, "service": s, "protection": state}, n)
          for (p, t, s), counts in protection.items() for state, n in counts.items()]),
        ("hycu_rcloud_entities_out_of_scope", "gauge",
         "Entités hors périmètre : politique exclude, source supprimée, ou découverte sans politique.",
         [({"protection_set": p, "type": t, "reason": r}, n)
          for (p, t), reasons in out_of_scope.items() for r, n in reasons.items()]),
        ("hycu_rcloud_entity_non_compliant", "gauge",
         f"1 par entité non conforme, avec son nom (au plus {MAX_NAMED} entités nommées).",
         [(labels, 1) for labels in named]),
        ("hycu_rcloud_entities_non_compliant_unnamed", "gauge",
         "Entités non conformes au-delà de la limite de nommage : à consulter dans la console R-Cloud.",
         [({}, non_compliant - len(named))]),
    ]

    # Les tableaux de bord sont des agrégats calculés par R-Cloud : s'il en manque un, on garde le reste.
    errors = 0
    for name in ("backups", "tasks", "events"):
        try:
            stats = rows(get(f"dashboards/{name}"))[0]
            week = {label: [num(v) for v in stats[field]] for label, field in RESULT_FIELDS.items()}
            if name == "backups":
                # Sauvegardes : 7 jours calendaires, l'indice 0 étant aujourd'hui (constaté : lui seul évolue).
                families.append(("hycu_rcloud_backups_today", "gauge", "Sauvegardes du jour, par résultat.",
                                 [({"result": label}, values[0]) for label, values in week.items()]))
            else:
                # Tâches et événements : les 7 tranches glissent en continu et la première se vide par
                # à-coups, elle ne vaut donc pas « aujourd'hui ». Seule leur somme sur 7 jours est stable.
                families.append((f"hycu_rcloud_{name}_7d", "gauge",
                                 f"{name.capitalize()} des 7 derniers jours, par résultat.",
                                 [({"result": label}, sum(values)) for label, values in week.items()]))
            if name == "tasks":
                families.append(("hycu_rcloud_tasks_in_progress", "gauge", "Tâches en cours d'exécution.",
                                 [({}, sum(num(v) for v in stats.get("inProgressCount") or []))]))
        except (ApiError, LookupError, TypeError) as e:
            errors += 1
            log.warning("Tableau de bord %s ignoré : %s", name, e or type(e).__name__)
    try:
        targets = rows(get("dashboards/targets"))[0]["buckets"]
        families += [
            ("hycu_rcloud_target_used_bytes", "gauge", "Espace utilisé sur la cible de sauvegarde.",
             [({"target": first(t, "name") or "?"}, num(t.get("totalUsageBytes"))) for t in targets]),
            ("hycu_rcloud_target_free_bytes", "gauge", "Espace libre sur la cible de sauvegarde.",
             [({"target": first(t, "name") or "?"}, num(t.get("freeSizeInBytes"))) for t in targets]),
            ("hycu_rcloud_target_accessible", "gauge", "1 si R-Cloud accède à la cible de sauvegarde, 0 sinon.",
             [({"target": first(t, "name") or "?"}, int(t.get("accessible") is not False)) for t in targets]),
        ]
    except (ApiError, LookupError, TypeError, AttributeError) as e:
        errors += 1
        log.warning("Tableau de bord targets ignoré : %s", e or type(e).__name__)
    families.append(("hycu_rcloud_dashboard_errors", "gauge",
                     "Tableaux de bord R-Cloud illisibles à la dernière collecte (0 à 4).", [({}, errors)]))
    return families


# --- Format texte Prometheus ----------------------------------------------------

def label_value(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def fmt_value(v) -> str:
    return str(int(v)) if float(v).is_integer() else repr(float(v))


def render(families: list) -> str:
    out = []
    for name, kind, help_text, samples in families:
        out.append(f"# HELP {name} {help_text}")
        out.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            lbl = ",".join(f'{k}="{label_value(v)}"' for k, v in labels.items())
            out.append(f"{name}{{{lbl}}} {fmt_value(value)}" if lbl else f"{name} {fmt_value(value)}")
    return "\n".join(out) + "\n"


# --- Boucle de collecte et serveur HTTP ------------------------------------------

class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.body = None          # None tant que la première collecte n'est pas finie
        self.last_success = 0.0


def collect_loop(state: State, rcloud: RCloud, interval: int) -> None:
    while True:
        # Durée mesurée sur l'horloge monotone : si l'heure du serveur est corrigée pendant une collecte
        # (NTP, date -s), time.time() recule et la pause calculée plus bas durerait des heures.
        t0 = time.monotonic()
        auth_up, up, data, error = 0, 0, [], None
        try:
            rcloud.token()
            auth_up = 1
            data = collect(rcloud.get)
            up = 1
        except Exception as e:  # une collecte ratée ne doit jamais tuer l'exporter
            error = e
        duration = time.monotonic() - t0
        with state.lock:
            if up:
                state.last_success = time.time()
            meta = [
                ("hycu_rcloud_up", "gauge", "1 si la dernière collecte API a réussi.", [({}, up)]),
                ("hycu_rcloud_auth_up", "gauge",
                 "1 si la clé API a été acceptée. 0 : clé refusée, expirée, ou service d'authentification injoignable.",
                 [({}, auth_up)]),
                ("hycu_rcloud_collect_duration_seconds", "gauge", "Durée de la dernière collecte.", [({}, duration)]),
                ("hycu_rcloud_last_success_timestamp_seconds", "gauge",
                 "Date (epoch) de la dernière collecte réussie.", [({}, state.last_success)]),
            ]
            # Échec : on n'expose que les métriques de santé, pas de vieilles données présentées comme actuelles.
            state.body = render(meta + data).encode()
        if error:
            log.error("Collecte en échec : %s", error)
        else:
            log.info("Collecte OK en %.1f s", duration)
        time.sleep(max(0, interval - duration))


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?", 1)[0] != "/metrics":
                self._send(404, b"Not found. Metrics are on /metrics\n")
                return
            with state.lock:
                body = state.body
            if body is None:
                self._send(503, b"First collection still running\n")
            else:
                self._send(200, body, "text/plain; version=0.0.4; charset=utf-8")

        def _send(self, code, body, ctype="text/plain; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # pas un log par scrape

    return Handler


def env_int(name: str, default: int) -> int:
    value = int(os.environ.get(name, default))
    if value < 1:
        raise ValueError(f"{name} doit être supérieur à 0")
    return value


def main() -> int:
    logging.basicConfig(format="[%(asctime)s] %(levelname)s %(message)s", level=logging.INFO, stream=sys.stderr)
    account = os.environ.get("RCLOUD_ACCOUNT_ID", "").strip()
    api_key = os.environ.get("RCLOUD_API_KEY", "").strip()
    missing = [n for n, v in (("RCLOUD_ACCOUNT_ID", account), ("RCLOUD_API_KEY", api_key)) if not v]
    if missing:
        log.error("Variables manquantes : %s", ", ".join(missing))
        return 1
    # L'identifiant du compte est injecté dans une URL : lettres, chiffres, '-' et '_' seulement.
    if not ACCOUNT_RE.match(account):
        log.error("RCLOUD_ACCOUNT_ID invalide : %r", account)
        return 1
    try:
        interval = env_int("RCLOUD_INTERVAL", 600)
        timeout = env_int("RCLOUD_TIMEOUT", 180)
        port = env_int("EXPORTER_PORT", 9878)
    except ValueError as e:
        log.error("Configuration invalide : %s", e)
        return 1
    addr = os.environ.get("EXPORTER_ADDR", "0.0.0.0")

    state = State()
    rcloud = RCloud(account, api_key, timeout)
    threading.Thread(target=collect_loop, args=(state, rcloud, interval), daemon=True).start()
    server = ThreadingHTTPServer((addr, port), make_handler(state))
    log.info("Exporter HYCU R-Cloud sur http://%s:%d/metrics, collecte toutes les %d s", addr, port, interval)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
