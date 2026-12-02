import copy
import json
import unittest
from pathlib import Path
from auditor import audit, render

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.snapshot=json.loads(Path("examples/snapshot.json").read_text())
    def test_demo(self):
        f=audit(self.snapshot)
        self.assertEqual(len(f),6)
        self.assertEqual(sum(x["severity"]=="HIGH" for x in f),4)
        self.assertEqual(len({x["control"] for x in f}),6)
    def test_empty(self):
        self.assertEqual(audit({k:[] for k in self.snapshot}),[])
    def test_missing_collection(self):
        del self.snapshot["trails"]
        with self.assertRaises(ValueError): audit(self.snapshot)
    def test_invalid_boolean(self):
        self.snapshot["iam_users"][0]["mfa"]="false"
        with self.assertRaises(ValueError): audit(self.snapshot)
    def test_ipv6_range(self):
        self.snapshot["security_groups"][0]["ingress"]=[dict(protocol="tcp",from_port=3000,to_port=4000,cidr="::/0")]
        self.assertTrue(any(f["control"]=="NET-01" for f in audit(self.snapshot)))
    def test_duplicate(self):
        self.snapshot["volumes"].append(copy.deepcopy(self.snapshot["volumes"][0]))
        with self.assertRaises(ValueError): audit(self.snapshot)
    def test_escaping(self):
        self.snapshot["iam_users"][0]["id"]="<script>bad</script>"
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;",render(audit(self.snapshot)))
        self.assertNotIn("<script>bad</script>",render(audit(self.snapshot)))
