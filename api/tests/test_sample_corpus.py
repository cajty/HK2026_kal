"""Send the 8 sample batches and verify expected HTTP codes."""

from __future__ import annotations

import base64
import copy
import json
import os
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from app import hklib
except ModuleNotFoundError as exc:  # host without cryptography
    raise unittest.SkipTest(str(exc))

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ModuleNotFoundError as exc:
    raise unittest.SkipTest(str(exc))

BASE_URL = os.environ.get("HK_BASE_URL", "http://localhost:19443")
TEAM_DIR = Path(__file__).resolve().parents[2]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sample_dir() -> Path | None:
    env = os.environ.get("HK_KIT_SAMPLE_CORPUS")
    if env:
        return Path(env)
    for parent in Path(__file__).resolve().parents:
        direct = parent / "KIT" / "sample-corpus"
        if direct.is_dir():
            return direct
        for candidate in parent.glob("*/KIT/sample-corpus"):
            if candidate.is_dir():
                return candidate
    return None


def _post(payload: dict) -> tuple[int, dict]:
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        BASE_URL + "/ingest/batch",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read() or b"{}")
        finally:
            error.close()


def _fresh(envelope: dict, *, batch_id: str | None = None) -> dict:
    copy_env = copy.deepcopy(envelope)
    copy_env["created_at"] = _now_iso()
    if batch_id is not None:
        copy_env["batch_id"] = batch_id
    return copy_env


def _solve_pow(challenge: str, payload_hash: str, bits: int = 6) -> int:
    nonce = 0
    while not hklib.pow_ok(challenge, payload_hash, nonce, bits):
        nonce += 1
    return nonce


def _other_key_batch() -> dict:
    private = ec.generate_private_key(ec.SECP256R1())
    public_b64 = base64.b64encode(
        private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()
    logs = [{
        "log_id": str(uuid.uuid4()),
        "timestamp": _now_iso(),
        "source_type": "http",
        "source_node": "other-key-node",
        "src_ip": "198.51.100.7",
        "dst_ip": "10.0.0.8",
        "subject_id": "other-key-person",
        "actor": "other-key-actor",
        "action": "login",
        "status": 200,
        "free_text": "signed by another key",
        "event_type": "normal",
    }]
    payload_hash = hklib.payload_hash(logs)
    signature = base64.b64encode(
        private.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))
    ).decode()
    challenge = "other-key-challenge"
    return {
        "batch_id": str(uuid.uuid4()),
        "created_at": _now_iso(),
        "source_module": "other-key-generator",
        "public_key": public_b64,
        "payload_hash": payload_hash,
        "signature": signature,
        "pow_challenge": challenge,
        "pow_nonce": _solve_pow(challenge, payload_hash, 6),
        "pow_difficulty": 6,
        "logs": logs,
    }


def _db_counts() -> tuple[int, int, int] | None:
    query = (
        "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM custody), "
        "(SELECT count(*) FROM rejections)"
    )
    try:
        result = subprocess.run(
            [
                "docker", "compose", "exec", "-T", "hot", "sh", "-c",
                f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -AtF , -c "{query}"',
            ],
            cwd=TEAM_DIR,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    parts = result.stdout.strip().split(",")
    if len(parts) != 3:
        return None
    return int(parts[0]), int(parts[1]), int(parts[2])


def _minio_counts() -> dict[str, int] | None:
    script = """
import json, os
from minio import Minio
hosts = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
out = {}
for node, host in hosts.items():
    client = Minio(host, access_key=os.environ["HK_MINIO_ROOT_USER"], secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
    out[node] = len(list(client.list_objects("logs", recursive=True)))
print(json.dumps(out))
"""
    try:
        result = subprocess.run(
            ["docker", "compose", "exec", "-T", "api", "python", "-"],
            cwd=TEAM_DIR,
            input=script,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


class SampleCorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        directory = _sample_dir()
        if directory is None:
            raise unittest.SkipTest("KIT/sample-corpus introuvable")
        cls.directory = directory
        cls.cases = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in directory.glob("*.json")
            if path.name != "manifest.json"
        }

    def _assert_rejected(self, payload: dict, expected_code: int, expected_cause: str) -> None:
        before_db = _db_counts()
        before_minio = _minio_counts()
        code, body = _post(payload)
        self.assertEqual(code, expected_code, body)
        self.assertEqual(body.get("cause"), expected_cause, body)
        if before_db is not None:
            after_db = _db_counts()
            self.assertEqual(after_db[0], before_db[0], "events modifié sur refus")
            self.assertEqual(after_db[1], before_db[1], "custody modifié sur refus")
            self.assertEqual(after_db[2], before_db[2] + 1, "rejections doit +1")
        if before_minio is not None:
            self.assertEqual(_minio_counts(), before_minio, "objet MinIO créé sur refus")

    def test_sample_corpus_8_batches(self) -> None:
        replay_id = str(uuid.uuid4())

        code, body = _post(_fresh(self.cases["01-normal-batch.json"], batch_id=str(uuid.uuid4())))
        self.assertEqual(code, 202, body)

        code, body = _post(_fresh(self.cases["02-mixed-security-batch.json"], batch_id=str(uuid.uuid4())))
        self.assertEqual(code, 202, body)

        code, body = _post(_fresh(self.cases["03-secret-leak-batch.json"], batch_id=str(uuid.uuid4())))
        self.assertEqual(code, 202, body)

        self._assert_rejected(_fresh(self.cases["04-invalid-signature-batch.json"]), 403, "signature")

        code, body = _post(_fresh(self.cases["05-replay-first.json"], batch_id=replay_id))
        self.assertEqual(code, 202, body)
        self._assert_rejected(
            _fresh(self.cases["06-replay-copy.json"], batch_id=replay_id), 409, "replay"
        )

        self._assert_rejected(_fresh(self.cases["07-insufficient-pow-batch.json"]), 429, "pow")
        self._assert_rejected(self.cases["08-clock-skew-future.json"], 422, "clock")

    def test_cumulative_defect_first_check_wins(self) -> None:
        # structure before pow/hash/signature/clock
        broken = _fresh(self.cases["07-insufficient-pow-batch.json"])
        broken.pop("source_module")
        self._assert_rejected(broken, 422, "structure")

        # pow before hash/key/signature/clock: sample 07 + tampered log + future clock
        broken = _fresh(self.cases["07-insufficient-pow-batch.json"])
        broken["logs"][0]["action"] = "tampered"
        broken["created_at"] = "2036-01-15T10:00:00Z"
        self._assert_rejected(broken, 429, "pow")

        # hash before signature/clock: sample 08 + tampered log
        broken = _fresh(self.cases["08-clock-skew-future.json"])
        broken["logs"][0]["action"] = "tampered"
        self._assert_rejected(broken, 422, "hash")

        # key before signature/clock: sample 08 + unknown public key bytes
        broken = copy.deepcopy(self.cases["08-clock-skew-future.json"])
        broken["public_key"] = base64.b64encode(b"\x30" * 120).decode()
        self._assert_rejected(broken, 403, "key")

        # signature before clock: sample 04 invalid signature + future clock
        broken = copy.deepcopy(self.cases["04-invalid-signature-batch.json"])
        broken["created_at"] = "2036-01-15T10:00:00Z"
        self._assert_rejected(broken, 403, "signature")

        # clock before replay: replay copy with future created_at
        replay_id = str(uuid.uuid4())
        code, body = _post(_fresh(self.cases["05-replay-first.json"], batch_id=replay_id))
        self.assertEqual(code, 202, body)
        broken = _fresh(self.cases["06-replay-copy.json"], batch_id=replay_id)
        broken["created_at"] = "2036-01-15T10:00:00Z"
        self._assert_rejected(broken, 422, "clock")

    def test_wrong_key_signed_batch_rejected(self) -> None:
        self._assert_rejected(_other_key_batch(), 403, "key")

    def test_docker_logs_have_no_plaintext_secrets_or_ids(self) -> None:
        case = self.cases["03-secret-leak-batch.json"]
        code, body = _post(_fresh(case, batch_id=str(uuid.uuid4())))
        self.assertEqual(code, 202, body)
        result = subprocess.run(
            ["docker", "compose", "logs", "--no-color"],
            cwd=TEAM_DIR,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            self.skipTest("docker compose logs indisponible")
        logs = result.stdout + result.stderr
        self.assertNotIn("HKDEV-", logs)
        self.assertNotIn("BEGIN PRIVATE KEY", logs)
        for event in case["logs"]:
            for field in ("src_ip", "dst_ip", "subject_id", "actor"):
                self.assertNotIn(event[field], logs, f"{field} en clair dans les logs")
        self.assertIn("ingest accepted", logs)


if __name__ == "__main__":
    unittest.main()
