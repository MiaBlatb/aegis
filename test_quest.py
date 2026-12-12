import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch, Mock

import audit as a
from quest import check_file, compare, KEY, ORIGINAL
from stand import fixture, stand


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.messages = []
        self.log = self.messages.append
        self.load(fixture())

    def load(self, rows):
        self.model = stand(self.folder, rows)
        self.p = self.model.project
        self.report = a.audit(self.model, self.folder, self.log)

    def fix(self):
        return a.fix(self.model, self.folder, self.log)

    def blocked(self):
        rows = self.model.scan()
        with self.assertRaises(a.Refusal):
            self.fix()
        self.assertEqual(self.model.scan(), rows)
        self.assertEqual(self.p.commits, 0)

    @unittest.skipUnless(KEY.exists(), "Архив организаторов не приложен")
    def test_reference(self):
        compare(a.read_pair(self.folder, "report"), self.log)

    @unittest.skipUnless(ORIGINAL.exists(), "Модель не приложена")
    def test_real_rnp_backup_and_tamper(self):
        check_file(ORIGINAL, self.log)
        copy = a.backup(ORIGINAL, self.folder)
        recovered = a.restore(copy)
        self.assertEqual(recovered.read_bytes(), ORIGINAL.read_bytes())
        with self.assertRaises(FileExistsError):
            a.restore(copy)
        with copy.open("ab") as f:
            f.write(b"!")
        with self.assertRaises(a.Refusal):
            a.restore(copy)
        with self.assertRaises(a.Refusal):
            check_file(copy, self.log)

    def test_filter_and_fallback(self):
        for value in ("", "\t  ", None, " None ", "nOnE", "NONE"):
            rows = fixture()
            rows[100016].update(name="  ", Encryption_Status=value)
            self.load(rows)
            self.assertEqual([r["id"] for r in self.report["vulnerable_objects"]], [100016, 100017])
            self.assertEqual(self.report["top_secret"][0]["name"], "Object_100016")
            self.assertEqual(self.fix(), 2)
            self.assertEqual(self.p.rows[100018][a.ENC], "None")

    def test_missing_encryption_registration(self):
        rows = fixture()
        for r in rows.values():
            del r[a.ENC]
        self.load(rows)
        self.assertEqual(self.fix(), 4)
        self.assertIsNone(self.p.rows[100020][a.ENC])
        self.assertEqual(self.fix(), 0)

    def test_unassigned_kind(self):
        rows = fixture()
        rows[100016]["kind"] = "door"
        del rows[100016][a.ENC]
        self.load(rows)
        self.assertEqual(self.fix(), 2)

    def test_no_security(self):
        rows = fixture()
        for r in rows.values():
            del r[a.SEC]
        self.load(rows)
        self.assertFalse(self.report["top_secret"])
        self.assertEqual(self.fix(), 0)

    def test_idempotence(self):
        self.assertEqual(self.fix(), 2)
        self.assertEqual(self.fix(), 0)
        self.assertEqual(self.p.commits, 1)
        a.verify_model(self.model, self.folder, self.report, self.log, after=True)
        self.assertFalse(a.make_report(self.model.scan())["vulnerable_objects"])

    def test_rollback(self):
        self.p.fail = 100017
        with self.assertRaises(RuntimeError):
            self.fix()
        self.assertEqual(self.p.rows, fixture())
        self.assertEqual((self.p.commits, self.p.rollbacks), (0, 1))
        self.assertFalse(any(line.startswith("APPLY") for line in self.messages))

    def test_manual_change(self):
        for key, value in ((a.SEC, "Public"), (a.ENC, "RSA"), ("name", "X"), ("uid", "other")):
            self.load(fixture())
            self.p.rows[100016][key] = value
            self.blocked()

    def test_added_object(self):
        self.p.rows[999] = dict(self.p.rows[100020], id=999, uid="new")
        self.blocked()
        self.assertIn("ID=999 добавлен объект", self.messages)

    def test_removed_object(self):
        del self.p.rows[100019]
        self.blocked()

    def test_dirty(self):
        self.p.dirty = True
        self.blocked()

    def test_bad_properties(self):
        with patch.object(self.p, "GetPropertyTypeS", return_value=1):
            with self.assertRaises(a.Refusal):
                self.model.scan()

    def test_localized_wall(self):
        rows = fixture()
        rows[100016]["name"] = "Wall: 200.00 mm"
        self.load(rows)
        self.assertEqual(self.report["top_secret"][0]["name"], "Стена: 200.00 мм")
        self.assertEqual(self.model.scan()[100016]["name"], "Wall: 200.00 mm")
        rows[100016]["name"] = "Wall: custom"
        self.assertEqual(a.make_report(rows)["top_secret"][0]["name"], "Wall: custom")

    def test_duplicate_property_guids(self):
        from renga import Renga
        p = Mock()
        p.HasFile.return_value = False
        mgr = p.PropertyManager
        mgr.PropertyCount = 2
        mgr.GetPropertyIdS.side_effect = lambda n: ("unused", "active")[n]
        mgr.GetPropertyNameS.return_value = a.ENC
        mgr.GetPropertyTypeS.return_value = 2
        items = p.Model.GetObjects.return_value
        items.Count = 1
        props = items.GetByIndex.return_value.GetProperties.return_value
        props.ContainsS.return_value = True
        values = {"active": True, "unused": False}
        def prop(key):
            result = Mock()
            result.HasValue.return_value = values[key]
            return result
        props.GetS.side_effect = prop
        self.assertEqual(Renga(p).properties(), {a.ENC: "active"})
        values["unused"] = True
        with self.assertRaises(a.Refusal):
            Renga(p).properties()
        values["active"] = values["unused"] = False
        with self.assertRaises(a.Refusal):
            Renga(p).properties()

    def test_canonical(self):
        raw = (self.folder / "report.json").read_bytes()
        self.assertTrue(raw.startswith(b'{"top_secret":['))
        self.assertIn("Стена".encode(), raw)
        self.assertEqual((self.folder / "report.sha256").read_bytes(), a.digest(raw).encode())
        self.assertEqual(a.canonical({"x": {"b": 1, "a": 2}}), b'{"x":{"a":2,"b":1}}')

    def test_tamper(self):
        path = self.folder / "report.json"
        data = path.read_bytes()
        for raw in (data + b" ", data.replace(b"100016", b"100018"), b"{", b"\xef\xbb\xbf" + data):
            path.write_bytes(raw)
            with self.assertRaises(a.Refusal) as ex:
                self.fix()
            self.assertEqual(str(ex.exception), a.ALERT)
        self.assertEqual(self.p.commits, 0)

    def test_invalid_schema_with_new_hash(self):
        for edit in ({"id": True}, {"id": 0}, {"id": "100016"}, {"id": 100018},
                     {"issue": "other"}, {"name": " "}, {"x": 1}):
            report = a.make_report(fixture())
            report["vulnerable_objects"][0].update(edit)
            a.save_pair(self.folder, "report", report)
            self.blocked()

    def test_incomplete_report(self):
        self.report["vulnerable_objects"].pop()
        a.save_pair(self.folder, "report", self.report)
        self.blocked()

    def test_duplicate_id(self):
        self.report["top_secret"] *= 2
        a.save_pair(self.folder, "report", self.report)
        self.blocked()

    def test_bad_json(self):
        for raw in (b"{", b'{"a":0,"a":1}', b"\xff"):
            (self.folder / "report.json").write_bytes(raw)
            (self.folder / "report.sha256").write_text(a.digest(raw))
            with self.assertRaises((a.Refusal, json.JSONDecodeError, UnicodeError)):
                self.fix()

    def test_missing_file(self):
        (self.folder / "report.sha256").unlink()
        with self.assertRaises(FileNotFoundError):
            self.fix()

    def test_backup_failure(self):
        with patch("audit.backup", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.fix()
        self.assertFalse(self.p.active)
        self.assertEqual(self.p.rows, fixture())


if __name__ == "__main__":
    unittest.main()
