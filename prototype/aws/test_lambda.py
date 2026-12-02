import json
import os
import unittest
from unittest.mock import patch

import lambda_function as app

ISSUER = "https://issuer.example"


class FakeDynamo:
    def __init__(self):
        self.reads = []
        self.rows = {
            ("principals", "alice"): {"active": {"BOOL": True}, "role": {"S": "applicant"},
                                      "campaign_id": {"S": "2026"}, "candidate_id": {"S": "A"}},
            ("principals", "bob"): {"active": {"BOOL": True}, "role": {"S": "applicant"},
                                    "campaign_id": {"S": "2026"}, "candidate_id": {"S": "B"}},
            ("principals", "staff"): {"active": {"BOOL": True}, "role": {"S": "staff"},
                                      "campaign_id": {"S": "2026"}},
            ("principals", "admin"): {"active": {"BOOL": True}, "role": {"S": "admin"},
                                      "campaign_id": {"S": "2026"}},
            ("results", "2026", "A"): {"status": {"S": "demo"}, "total_score": {"N": "270"},
                                       "private": {"S": "hidden"}},
            ("results", "2026", "B"): {"status": {"S": "demo"}, "total_score": {"N": "255"}},
            ("results", "other", "C"): {"status": {"S": "demo"}, "total_score": {"N": "300"}},
        }

    def get_item(self, *, TableName, Key, ProjectionExpression, ExpressionAttributeNames, ConsistentRead):
        assert ConsistentRead
        key = (TableName, *(value["S"] for value in Key.values()))
        self.reads.append(key)
        row = self.rows.get(key, {})
        fields = [ExpressionAttributeNames[alias] for alias in ProjectionExpression.split(", ")]
        return {"Item": {field: row[field] for field in fields if field in row}}


class TestLambda(unittest.TestCase):
    def setUp(self):
        self.db = FakeDynamo()
        self.enterContext(patch.dict(os.environ, JWT_ISSUER=ISSUER,
                                     PRINCIPALS_TABLE="principals", RESULTS_TABLE="results"))
        self.enterContext(patch.object(app, "_store", return_value=app.DynamoStore(self.db)))

    def request(self, subject, name=None, arguments=None, *, issuer=ISSUER, scopes=("agent/tools",)):
        event = {"version": "2.0", "routeKey": "GET /tools"}
        if subject is not None:
            event["requestContext"] = {"authorizer": {"jwt": {
                "claims": {"sub": subject, "iss": issuer, "role": "admin"}, "scopes": scopes,
            }}}
        if name is not None:
            event["routeKey"] = "POST /tools/call"
            event["body"] = json.dumps({"name": name, "arguments": arguments or {}})
        response = app.lambda_handler(event, None)
        self.assertEqual(response["headers"]["cache-control"], "no-store")
        return response["statusCode"], json.loads(response["body"])

    def test_authentication(self):
        for result in (self.request(None), self.request("alice", issuer="wrong"),
                       self.request("alice", scopes=())):
            self.assertEqual(result[0], 401)
        self.assertEqual(self.db.reads, [])

    def test_role_lists(self):
        for subject, own, campaign in (("alice", True, False), ("staff", False, True),
                                        ("admin", False, True)):
            status, body = self.request(subject)
            self.assertEqual(status, 200)
            names = {tool["name"] for tool in body["tools"]}
            self.assertIn("get_admissions_faq", names)
            self.assertEqual("get_my_ege_results" in names, own)
            self.assertEqual("get_campaign_ege_results" in names, campaign)
            self.assertNotIn("sql_query", names)

    def test_applicant_reads_only_own_record(self):
        for subject, score in (("alice", 270), ("bob", 255), ("alice", 270)):
            self.assertEqual(self.request(subject, "get_my_ege_results"),
                             (200, {"result": {"status": "demo", "total_score": score}}))

    def test_rejects_candidate_override_and_direct_forbidden_calls(self):
        self.assertEqual(self.request("alice", "get_my_ege_results", {"candidate_id": "B"})[0], 400)
        self.assertEqual(self.request("alice", "get_campaign_ege_results", {"candidate_id": "B"})[0], 403)
        self.assertEqual(self.request("admin", "sql_query")[0], 403)
        self.assertTrue(all(read[0] == "principals" for read in self.db.reads))

    def test_staff_and_admin_are_campaign_scoped(self):
        for subject in ("staff", "admin"):
            tool = "get_campaign_ege_results"
            self.assertEqual(self.request(subject, tool, {"candidate_id": "A"})[0], 200)
            self.assertEqual(self.request(subject, tool, {"candidate_id": "C"})[0], 404)
            self.assertEqual(self.request(subject, tool, {"candidate_id": "C", "campaign_id": "other"})[0], 400)
        self.assertNotIn(("results", "other", "C"), self.db.reads)

    def test_disabling_access_is_effective_on_next_call(self):
        self.assertEqual(self.request("alice", "get_my_ege_results")[0], 200)
        self.db.rows["principals", "alice"]["active"] = {"BOOL": False}
        self.assertEqual(self.request("alice", "get_my_ege_results")[0], 403)
        self.assertEqual(self.request("unknown")[0], 403)


if __name__ == "__main__":
    unittest.main()
