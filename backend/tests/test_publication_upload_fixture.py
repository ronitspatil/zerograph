"""The large-upload fixture must be bounded, valid NDJSON with verifiable stored data."""
import importlib.util
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    "publication_upload_fixture", Path(__file__).parents[1] / "scripts" / "qualify_publication.py"
)
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)


class Entity:
    def __init__(self, identity):
        self.id = identity
        self.calls = 0

    def model_dump(self, mode):
        self.calls += 1
        return {"id": self.id, "metadata": {"existing": "retained"}}


class UploadFixtureTests(unittest.TestCase):
    def test_lines_are_lazy_and_preserve_original_metadata(self):
        nodes = [Entity("node:α"), Entity("node:b")]
        snapshot = SimpleNamespace(nodes=nodes, edges=[Entity("edge:1")])
        lines = qualification.encoded_lines(snapshot, 25)
        self.assertEqual([n.calls for n in nodes], [0, 0])
        first = json.loads(next(lines))
        self.assertEqual([n.calls for n in nodes], [1, 0])
        self.assertEqual(first["node"]["metadata"]["existing"], "retained")
        self.assertEqual(len(first["node"]["metadata"][qualification.PAYLOAD_KEY]), 25)
        self.assertEqual(nodes[0].model_dump("json")["metadata"], {"existing": "retained"})
        self.assertIn("edge", json.loads(list(lines)[-1]))

    def test_target_is_accepted_entity_data_with_bounded_chunks(self):
        snapshot = SimpleNamespace(nodes=[Entity(f"node:{i}") for i in range(20)], edges=[])
        padding = qualification.payload_size(snapshot, 50_000)
        bodies = list(qualification.chunks(snapshot, 4_000, padding))
        self.assertGreaterEqual(sum(map(len, bodies)), 50_000)
        self.assertTrue(all(len(body) <= 4_000 for body in bodies))
        documents = [json.loads(line)["node"] for body in bodies for line in body.splitlines()]
        self.assertEqual(len(documents), 20)
        verified = qualification.verify_payload_records(
            ({"payload": json.dumps(node)} for node in documents), 20, padding
        )
        self.assertTrue(verified["all_payloads_match"])
        self.assertEqual(verified["metadata_bytes_verified"], 20 * padding)
        self.assertEqual(bodies, list(qualification.chunks(snapshot, 4_000, padding)))

    def test_corruption_missing_or_duplicate_stored_data_fails(self):
        payload = {"id": "a", "metadata": {qualification.PAYLOAD_KEY: qualification.fixture_payload("a", 10)}}
        record = {"payload": json.dumps(payload)}
        for rows in ([], [record, record]):
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                qualification.verify_payload_records(rows, 1, 10)
        payload["metadata"][qualification.PAYLOAD_KEY] = "corrupted!"
        with self.assertRaises(AssertionError):
            qualification.verify_payload_records([{"payload": json.dumps(payload)}], 1, 10)

    def test_invalid_sizes_fail_and_default_has_no_added_metadata(self):
        snapshot = SimpleNamespace(nodes=[Entity("a")], edges=[])
        for limit in (0, -1, 1):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                list(qualification.chunks(snapshot, limit))
        with self.assertRaises(ValueError):
            qualification.payload_size(snapshot, -1)
        with self.assertRaises(ValueError):
            qualification.payload_size(SimpleNamespace(nodes=[], edges=[]), 50)
        self.assertEqual(qualification.payload_size(snapshot, 0), 0)
        node = json.loads(next(qualification.encoded_lines(snapshot)))["node"]
        self.assertNotIn(qualification.PAYLOAD_KEY, node["metadata"])


if __name__ == "__main__":
    unittest.main()
