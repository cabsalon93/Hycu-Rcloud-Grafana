"""Tests hors ligne de l'exporter R-Cloud : fausse API, aucun appel réseau.  python -m unittest"""

import base64
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

import hycu_rcloud_exporter as ex

PS = "11111111-aaaa"
FAKE_API = {
    "sourceConfiguration/protectionSets": {"items": [{"uuid": PS, "name": "Production"}]},
    f"protectionSets/{PS}/vms": {"items": [
        {"uuid": "v1", "name": "srv-ok", "protection": "PROTECTED", "compliancy": "GREEN", "policyName": "Gold"},
        {"uuid": "v2", "name": 'srv"bad', "protection": "PROTECTED", "compliancy": "RED", "policyName": "Gold"},
        {"uuid": "v3", "name": "srv-new", "protection": "UNPROTECTED", "compliancy": "RED", "policyName": "Gold"},
        {"uuid": "v4", "name": "srv-grey", "protection": "PROTECTED", "compliancy": "GREY", "policyName": "Gold"},
        {"uuid": "v5", "name": "srv-excl", "protection": "UNPROTECTED", "policyName": "exclude"},
        {"uuid": "v6", "name": "srv-gone", "protection": "PROTECTED_DELETED", "compliancy": "GREEN"},
        {"uuid": "v7", "name": "srv-seen", "protection": "UNPROTECTED"},
    ]},
    f"protectionSets/{PS}/buckets": {"items": []},
    # forme réelle d'une entité SaaS : service et nom lisible dans l'objet « saas »
    f"protectionSets/{PS}/saas": [
        {"uuid": "s1", "name": "id-technique-1", "protection": "PROTECTED", "compliancy": "GREEN", "policyName": "Bronze",
         "saas": {"type": "MicrosoftTeams", "sourceDisplayType": "Microsoft M365 Teams",
                  "displayContext": {"displayName": "Equipe A"}}},
        {"uuid": "s2", "name": "id-technique-2", "protection": "UNPROTECTED", "compliancy": "RED", "policyName": "Bronze",
         "saas": {"type": "MicrosoftExchange", "displayContext": {"displayName": "Boîte B (b@exemple.fr)"}}},
        {"uuid": "s3", "name": "id-technique-3", "protection": "UNDEFINED", "compliancy": "GREY", "policyName": "exclude",
         "saas": {"type": "MicrosoftExchange"}},
        {"uuid": "s4", "name": "id-technique-4", "protection": "UNPROTECTED", "compliancy": "GREY", "policyName": None,
         "saas": {"type": "MicrosoftExchange"}},
    ],
    "dashboards/backups": {"items": [{"failedCount": [3, 9, 9, 9, 9, 9, 9], "warningCount": [1, 0, 0, 0, 0, 0, 0],
                                      "successCount": [40, 0, 0, 0, 0, 0, 0]}]},
    "dashboards/tasks": {"items": [{"failedCount": [0, 1, 0, 0, 0, 1, 0], "warningCount": [0] * 7,
                                    "successCount": [4, 121, 59, 50, 147, 211, 208],
                                    "inProgressCount": [6, 7, 1, 0, 0, 1, 0]}]},
    # dashboards/events absent : ce tableau de bord doit être ignoré sans faire échouer la collecte
    "dashboards/targets": {"items": [{"buckets": [
        {"name": "s3-backup", "totalUsageBytes": 750, "freeSizeInBytes": 250, "accessible": True},
        {"name": "s3-panne", "totalUsageBytes": 1, "freeSizeInBytes": 1, "accessible": False}]}]},
}


def fake_get(path, params=None):
    if path not in FAKE_API:
        raise ex.ApiError(f"/api/v2/{path} : HTTP 404", 404)
    return FAKE_API[path]


class CollectTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with mock.patch.object(ex.log, "warning"):
            cls.text = ex.render(ex.collect(fake_get))

    def assertLine(self, line):
        self.assertIn(line + "\n", self.text)

    def test_compliance_counts_only_in_scope_entities(self):
        base = 'hycu_rcloud_entities{protection_set="Production",type="vm",service="vm",compliance='
        self.assertLine(base + '"compliant"} 1')
        self.assertLine(base + '"non_compliant"} 2')   # dont srv-new : politique affectée, jamais sauvegardée
        self.assertLine(base + '"not_evaluated"} 1')
        self.assertLine(base + '"warning"} 0')

    def test_protection_counts_like_rcloud_sources_screen(self):
        # 7 VM dont 1 source supprimée (non comptée) : 3 PROTECTED, 1 politique exclude, 2 non protégées
        base = 'hycu_rcloud_entities_protection{protection_set="Production",type="vm",service="vm",protection='
        self.assertLine(base + '"protected"} 3')
        self.assertLine(base + '"excluded"} 1')
        self.assertLine(base + '"unprotected"} 2')
        # une entité exclue (état UNDEFINED, politique exclude) n'est pas comptée comme non protégée
        base = 'hycu_rcloud_entities_protection{protection_set="Production",type="saas",service="MicrosoftExchange",protection='
        self.assertLine(base + '"protected"} 0')
        self.assertLine(base + '"excluded"} 1')
        self.assertLine(base + '"unprotected"} 2')

    def test_out_of_scope_reasons(self):
        base = 'hycu_rcloud_entities_out_of_scope{protection_set="Production",type="vm",reason='
        self.assertLine(base + '"excluded"} 1')
        self.assertLine(base + '"deleted"} 1')
        self.assertLine(base + '"no_policy"} 1')

    def test_saas_service_and_display_name(self):
        self.assertLine('hycu_rcloud_entities{protection_set="Production",type="saas",service="Microsoft M365 Teams",compliance="compliant"} 1')
        self.assertLine('hycu_rcloud_entities{protection_set="Production",type="saas",service="MicrosoftExchange",compliance="non_compliant"} 1')
        self.assertLine('hycu_rcloud_entity_non_compliant{protection_set="Production",type="saas",service="MicrosoftExchange",'
                        'name="Boîte B (b@exemple.fr)",policy="Bronze"} 1')
        self.assertLine('hycu_rcloud_entities_out_of_scope{protection_set="Production",type="saas",reason="excluded"} 1')
        self.assertLine('hycu_rcloud_entities_out_of_scope{protection_set="Production",type="saas",reason="no_policy"} 1')

    def test_non_compliant_entities_are_named_and_escaped(self):
        self.assertLine('hycu_rcloud_entity_non_compliant{protection_set="Production",type="vm",service="vm",'
                        'name="srv\\"bad",policy="Gold"} 1')
        self.assertLine('hycu_rcloud_entities_non_compliant_unnamed 0')

    def test_named_entities_are_capped(self):
        many = dict(FAKE_API)
        many[f"protectionSets/{PS}/saas"] = []
        many[f"protectionSets/{PS}/vms"] = {"items": [
            {"uuid": str(i), "name": f"vm{i}", "protection": "PROTECTED", "compliancy": "RED"} for i in range(ex.MAX_NAMED + 5)]}
        with mock.patch.object(ex.log, "warning"):
            text = ex.render(ex.collect(lambda p, params=None: many[p] if p in many else fake_get(p)))
        self.assertEqual(text.count("hycu_rcloud_entity_non_compliant{"), ex.MAX_NAMED)
        self.assertIn("hycu_rcloud_entities_non_compliant_unnamed 5\n", text)
        self.assertIn(f'compliance="non_compliant"}} {ex.MAX_NAMED + 5}\n', text)

    def test_backups_today_uses_index_zero(self):
        self.assertLine('hycu_rcloud_backups_today{result="failed"} 3')
        self.assertLine('hycu_rcloud_backups_today{result="success"} 40')

    def test_tasks_are_summed_over_seven_days(self):
        # la première tranche des tâches n'est pas « aujourd'hui » : on expose la somme et les tâches en cours
        self.assertLine('hycu_rcloud_tasks_7d{result="success"} 800')
        self.assertLine('hycu_rcloud_tasks_7d{result="failed"} 2')
        self.assertLine('hycu_rcloud_tasks_in_progress 15')
        self.assertNotIn("hycu_rcloud_tasks_today", self.text)

    def test_missing_dashboard_is_skipped_not_fatal(self):
        self.assertNotIn("hycu_rcloud_events_7d", self.text)
        self.assertLine("hycu_rcloud_dashboard_errors 1")

    def test_targets(self):
        self.assertLine('hycu_rcloud_target_used_bytes{target="s3-backup"} 750')
        self.assertLine('hycu_rcloud_target_free_bytes{target="s3-backup"} 250')
        self.assertLine('hycu_rcloud_target_accessible{target="s3-backup"} 1')
        self.assertLine('hycu_rcloud_target_accessible{target="s3-panne"} 0')

    def test_entity_list_error_is_fatal(self):
        def broken(path, params=None):
            raise ex.ApiError("HTTP 500", 500)
        with self.assertRaises(ex.ApiError):
            ex.collect(broken)


class PaginationTest(unittest.TestCase):
    def test_reads_every_page(self):
        pages = {1: [{"uuid": i} for i in range(ex.PAGE_SIZE)], 2: [{"uuid": "last"}]}
        calls = []

        def get(path, params):
            calls.append(params)
            return {"items": pages[params["pageNumber"]]}
        self.assertEqual(len(ex.list_all(get, "x")), ex.PAGE_SIZE + 1)
        self.assertEqual([c["pageNumber"] for c in calls], [1, 2])
        self.assertEqual(calls[0]["pageSize"], ex.PAGE_SIZE)

    def test_endless_pagination_raises(self):
        with mock.patch.object(ex, "MAX_PAGES", 3), self.assertRaises(ex.ApiError):
            ex.list_all(lambda path, params: [{"uuid": 1}] * ex.PAGE_SIZE, "x")

    def test_rows_shapes(self):
        self.assertEqual(ex.rows([{"a": 1}, "bruit"]), [{"a": 1}])
        self.assertEqual(ex.rows({"data": {"items": [{"a": 1}]}}), [{"a": 1}])
        self.assertEqual(ex.rows({"items": None}), [])
        self.assertEqual(ex.rows("texte"), [])


def jwt(exp):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"eyJh.{payload}.sig"


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def fake_http(url, headers, data=None, timeout=0):
            self.calls.append((url, headers, data))
            if url == ex.AUTH_URL:
                return {"access_token": "Bearer " + jwt(4_000_000_000)}
            if url.startswith("https://registry."):
                return {"items": [{"endpointURL": self.manager_url}]}
            return {"items": []}
        self.manager_url = "https://manager.example/"
        patcher = mock.patch.object(ex, "http_json", fake_http)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.rc = ex.RCloud("acct-1", "id:secret", 30)

    def test_key_exchange_then_bearer_on_manager(self):
        self.rc.get("dashboards/tasks", {"pageSize": 5})
        self.rc.get("dashboards/tasks")
        urls = [c[0] for c in self.calls]
        self.assertEqual(urls.count(ex.AUTH_URL), 1)   # jeton réutilisé
        self.assertEqual(sum(u.startswith("https://registry.") for u in urls), 1)
        auth_headers = self.calls[[c[0] for c in self.calls].index(ex.AUTH_URL)]
        self.assertEqual(auth_headers[1]["Authorization"], "Basic " + base64.b64encode(b"id:secret").decode())
        self.assertEqual(auth_headers[2], b"grant_type=client_credentials")
        api_call = self.calls[-2]
        self.assertEqual(api_call[0], "https://manager.example/api/v2/dashboards/tasks?pageSize=5")
        self.assertEqual(api_call[1]["Authorization"], "Bearer " + jwt(4_000_000_000))

    def test_non_https_manager_is_refused(self):
        self.manager_url = "http://manager.example"
        with self.assertRaises(ex.ApiError):
            self.rc.get("x")
        self.assertFalse(any("Bearer" in c[1].get("Authorization", "") for c in self.calls))  # jeton jamais envoyé

    def test_expired_token_is_renewed(self):
        self.rc.token()
        self.rc._token_until = 0
        self.rc.token()
        self.assertEqual([c[0] for c in self.calls].count(ex.AUTH_URL), 2)

    def test_jwt_expiry(self):
        self.assertEqual(ex.jwt_expiry(jwt(1234)), 1234.0)
        self.assertIsNone(ex.jwt_expiry("pas-un-jwt"))


class HttpEndpointTest(unittest.TestCase):
    def test_metrics_endpoint(self):
        state = ex.State()
        server = ThreadingHTTPServer(("127.0.0.1", 0), ex.make_handler(state))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(url + "/metrics")
            self.assertEqual(cm.exception.code, 503)  # première collecte pas finie
            cm.exception.close()
            state.body = b"hycu_rcloud_up 1\n"
            with urllib.request.urlopen(url + "/metrics") as r:
                self.assertEqual(r.read(), b"hycu_rcloud_up 1\n")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(url + "/")
            self.assertEqual(cm.exception.code, 404)
            cm.exception.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
