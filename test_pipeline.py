import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import model
import pipeline as p


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.private, self.trusted = p.keys(self.root / "keys")
        self.bundle = self.root / "release"
        p.build(self.bundle, self.private)

    def test_inference(self):
        centers = p.verify(self.bundle, self.trusted)
        self.assertEqual(model.predict(centers, [30, 48]), "normal")
        self.assertEqual(model.predict(centers, [46, 60]), "degraded")

    def test_tampering(self):
        for path in self.bundle.iterdir():
            with self.subTest(file=path.name):
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaises(p.Rejected):
                    p.verify(self.bundle, self.trusted)
                path.write_bytes(original)

    def test_unsigned(self):
        (self.bundle / "manifest.sig").unlink()
        with self.assertRaises(FileNotFoundError):
            p.verify(self.bundle, self.trusted)

    def test_wrong_trust_anchor(self):
        _, other = p.keys(self.root / "other")
        with self.assertRaisesRegex(p.Rejected, "signature"):
            p.verify(self.bundle, other)

    def test_signed_but_incorrect_claims(self):
        path = self.bundle / "manifest.json"
        original = json.loads(path.read_bytes())
        for field, value, reason in (("correct_of_200", 200, "quality"),
                                     ("training_sha256", "0" * 64, "training"),
                                     ("source_sha256", "0" * 64, "training")):
            with self.subTest(field=field):
                path.write_bytes(p.encode({**original, field: value}))
                (self.bundle / "manifest.sig").write_bytes(p.openssl(
                    "pkeyutl", "-sign", "-rawin", "-inkey", self.private, "-in", path))
                with self.assertRaisesRegex(p.Rejected, reason):
                    p.verify(self.bundle, self.trusted)

    def test_signed_model_must_reproduce(self):
        with patch.object(model, "train", return_value={"normal": [0, 0]}), \
                patch.object(model, "evaluate", return_value=200):
            p.build(self.root / "alternate", self.private)
        with self.assertRaisesRegex(p.Rejected, "rebuild"):
            p.verify(self.root / "alternate", self.trusted)

    def test_low_score_stops_build(self):
        with patch.object(model, "evaluate", return_value=169):
            with self.assertRaisesRegex(p.Rejected, "threshold"):
                p.build(self.root / "bad", self.private)
        self.assertFalse((self.root / "bad").exists())
