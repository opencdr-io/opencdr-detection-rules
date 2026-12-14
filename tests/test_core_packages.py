"""Offline integrity checks for the versioned Core package catalog.

These checks do not evaluate events, install rules or establish telemetry delivery.
Run: python3 -m unittest discover -s tests -p test_core_packages.py -v
The checkout must contain the release's immutable source commit (CI fetches history).
"""

import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
RELEASE_ID = "aws-core-packages-2026-12-14"
PACKAGE = ROOT / "catalog/packages" / RELEASE_ID
SOURCE_PREFIX = "catalog/source/" + RELEASE_ID + "/"
RELEASE_PATH = ROOT / "catalog/releases" / (RELEASE_ID + ".json")
PROFILE_COUNTS = {"aws-essential": 11, "aws-standard": 20, "aws-extended": 26}
SETS = {
    "aws-root-admin": ["003_root_console_login", "004_root_access_key_created", "009_admin_policy_attached"],
    "aws-security-controls": ["012_cloudtrail_tampered", "013_guardduty_tampered", "014_config_recorder_stopped", "015_security_hub_disabled"],
    "aws-guardduty-curated": ["024_guardduty_iam_credential_compromise", "025_guardduty_ec2_backdoor_malware", "026_guardduty_s3_exposure_exfiltration", "027_guardduty_attack_sequence"],
    "aws-identity": ["001_console_login_no_mfa", "002_root_account_any_action", "005_iam_user_created", "006_access_key_created", "007_iam_role_created", "010_wildcard_inline_policy"],
    "aws-storage-secrets": ["016_secretsmanager_accessed", "017_ssm_parameter_accessed", "018_s3_bucket_made_public"],
    "aws-rds": ["031_rds_snapshot_public_restore", "033_rds_export_requested"],
    "aws-dynamodb": ["034_dynamodb_export_requested", "035_dynamodb_scan_observed"],
    "aws-network": ["011_security_group_opened"],
    "aws-guardduty-expanded": ["028_guardduty_catchall"],
}
POSTURE = {
    "selection_effect": "prepare-review-only",
    "response": "separate-explicit-effects-review",
    "activation": "separate-authorized-release",
    "source_modification": "forbidden-by-metadata",
}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return result


def decode(raw):
    def invalid_constant(value):
        raise ValueError("Nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def read_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular catalog file: " + str(path))
    return decode(path.read_bytes())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(*arguments):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(ROOT), *arguments],
        env=environment, stderr=subprocess.PIPE,
    )


def source_blob(commit, logical_path):
    path = PurePosixPath(logical_path)
    if (path.is_absolute() or ".." in path.parts or "\\" in logical_path
            or path.as_posix() != logical_path or len(path.parts) != 2
            or path.parts[0] not in {"cloudtrail", "guardduty"} or path.suffix != ".json"):
        raise ValueError("Unsafe source path")
    full = SOURCE_PREFIX + logical_path
    listing = git("ls-tree", "-z", commit, "--", full).split(b"\0")
    if len(listing) != 2 or listing[-1]:
        raise ValueError("Missing or ambiguous source blob")
    fields, actual_path = listing[0].split(b"\t", 1)
    mode, kind, _ = fields.split()
    if mode != b"100644" or kind != b"blob" or actual_path.decode() != full:
        raise ValueError("Source must be a regular nonexecutable Git blob")
    return git("show", commit + ":" + full)


def resolve(profile_id, profiles, sets):
    selected, visiting, visited = set(), set(), set()

    def visit(identity):
        if identity in visiting:
            raise ValueError("Profile cycle")
        if identity in visited:
            return
        if identity not in profiles:
            raise ValueError("Unknown profile: " + identity)
        visiting.add(identity)
        profile = profiles[identity]
        if profile.get("extends"):
            visit(profile["extends"])
        for set_id in profile["set_ids"]:
            if set_id not in sets:
                raise ValueError("Unknown set: " + set_id)
            selected.update(sets[set_id]["rule_ids"])
        visiting.remove(identity)
        visited.add(identity)

    visit(profile_id)
    return selected


def conditions(document):
    if isinstance(document, dict):
        if "op" in document:
            yield document
        for value in document.values():
            yield from conditions(value)
    elif isinstance(document, list):
        for value in document:
            yield from conditions(value)


class CorePackageCatalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.release = read_json(RELEASE_PATH)
        cls.quality_path = PACKAGE / "quality/rule-reviews.json"
        cls.quality = read_json(cls.quality_path)
        cls.profiles = {p.stem: read_json(p) for p in (PACKAGE / "profiles").glob("*.json")}
        cls.sets = {p.stem: read_json(p) for p in (PACKAGE / "sets").glob("*.json")}

    def test_all_catalog_json_is_unambiguous(self):
        for path in sorted((ROOT / "catalog").rglob("*.json")):
            with self.subTest(path=path.relative_to(ROOT)):
                read_json(path)
        with self.assertRaises(ValueError):
            decode('{"same":1,"same":2}')
        with self.assertRaises(ValueError):
            decode('{"bad":NaN}')

    def test_release_binds_the_exact_source_and_quality(self):
        release = self.release
        self.assertEqual(release["schema_version"], "2.0.0")
        self.assertEqual(release["id"], RELEASE_ID)
        self.assertEqual(release["repository"], "https://github.com/dbnz-io/opencdr-detection-rules")
        self.assertEqual(release["minimum_rule_contract"], "3.2.0")
        self.assertRegex(release["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(git("cat-file", "-t", release["commit"]).strip(), b"commit")
        git("merge-base", "--is-ancestor", release["commit"], "HEAD")
        self.assertEqual(release["quality_review"], {
            "path": self.quality_path.relative_to(ROOT).as_posix(),
            "sha256": digest(self.quality_path.read_bytes()),
        })
        entries = release["entries"]
        self.assertEqual(len(entries), 26)
        self.assertEqual(len({entry["id"] for entry in entries}), 26)
        self.assertEqual(len({entry["path"] for entry in entries}), 26)
        self.assertEqual({entry["id"] for entry in entries}, set().union(*map(set, SETS.values())))

    def test_source_bytes_identity_dependencies_and_effects_are_exact(self):
        release = self.release
        expected_paths = set()
        for entry in release["entries"]:
            with self.subTest(rule=entry["id"]):
                raw = source_blob(release["commit"], entry["path"])
                path = ROOT / (SOURCE_PREFIX + entry["path"])
                self.assertFalse(path.is_symlink())
                self.assertEqual(path.read_bytes(), raw)
                self.assertLessEqual(len(raw), 65536)
                self.assertEqual(digest(raw), entry["sha256"])
                document = decode(raw)
                self.assertEqual(document["rule_id"], entry["id"])
                self.assertEqual(document["rule_kind"], entry["kind"])
                self.assertEqual(entry["kind"], "signal")
                self.assertIs(type(document["version"]), int)
                self.assertEqual(document["version"], entry["version"])
                self.assertEqual(document["tags"], entry["tags"])
                self.assertEqual(entry["scope"], "default")
                self.assertEqual(entry["quality_status"], "validated-content")
                self.assertIs(document["enabled"], True)
                self.assertIs(entry["source_enabled"], True)
                self.assertIs(type(document["notify"]), bool)
                self.assertIs(document["notify"], entry["source_notify"])
                self.assertIs(entry["response_review_required"], False)
                self.assertEqual(entry["dependency_review"], {"references": [], "dynamic_signal_selection": []})
                self.assertFalse(document.get("response_module"))
                self.assertEqual(document.get("response_actions", []), [])
                self.assertFalse({"rev", "updated_by", "updated_at", "timestamp"} & document.keys())
                self.assertFalse(any("list" in condition["op"] or "list_id" in condition
                                     for condition in conditions(document)))
                expected_paths.add(path.relative_to(ROOT).as_posix())
        self.assertEqual({p.relative_to(ROOT).as_posix() for p in (ROOT / SOURCE_PREFIX).rglob("*.json")}, expected_paths)

    def test_quality_assesses_only_the_exact_released_rules(self):
        self.assertEqual(self.quality["schema_version"], "2.0.0")
        reviews = self.quality["rules"]
        self.assertEqual(len(reviews), 26)
        by_id = {review["rule_id"]: review for review in reviews}
        self.assertEqual(len(by_id), 26)
        self.assertEqual(set(by_id), {entry["id"] for entry in self.release["entries"]})
        for entry in self.release["entries"]:
            with self.subTest(rule=entry["id"]):
                review = by_id[entry["id"]]
                document = decode(source_blob(self.release["commit"], entry["path"]))
                self.assertIs(review["assessment_complete"], True)
                self.assertEqual(review["quality_status"], "validated-content")
                self.assertEqual(review["version"], entry["version"])
                self.assertEqual(review["source_path"], entry["path"])
                self.assertEqual(review["source_sha256"], entry["sha256"])
                self.assertEqual(review["signal_logic"], document["conditions"])
                self.assertEqual(review["severity"], document["severity"])
                self.assertEqual(review["response_policy"]["automatic_actions"], [])
                self.assertIs(review["response_policy"]["notify"], document["notify"])

    def test_exact_cumulative_profiles_and_recipe_scope(self):
        self.assertEqual(set(self.profiles), set(PROFILE_COUNTS))
        self.assertEqual(set(self.sets), set(SETS))
        for identity, document in [*self.profiles.items(), *self.sets.items()]:
            with self.subTest(recipe=identity):
                self.assertEqual(document["id"], identity)
                self.assertEqual(document["schema_version"], "2.0.0")
                self.assertEqual(document["version"], "2.0.0")
                self.assertEqual(document["catalog_release"], RELEASE_ID)
                self.assertEqual(document["status"], "content-ready")
                self.assertEqual(document["kind"], "profile" if identity in self.profiles else "set")
        for identity, expected in SETS.items():
            self.assertEqual(self.sets[identity]["rule_ids"], expected)
            self.assertEqual(len(expected), len(set(expected)))
        previous = set()
        for identity, count in PROFILE_COUNTS.items():
            selected = resolve(identity, self.profiles, self.sets)
            self.assertEqual(len(selected), count)
            self.assertLessEqual(previous, selected)
            self.assertEqual(self.profiles[identity]["posture"], POSTURE)
            previous = selected
        self.assertEqual(previous, {entry["id"] for entry in self.release["entries"]})

    def test_dangling_or_cyclic_profiles_are_rejected(self):
        changed = copy.deepcopy(self.profiles)
        changed["aws-essential"]["extends"] = "aws-extended"
        with self.assertRaisesRegex(ValueError, "cycle"):
            resolve("aws-extended", changed, self.sets)
        changed = copy.deepcopy(self.profiles)
        changed["aws-standard"]["set_ids"] = ["unknown-set"]
        with self.assertRaisesRegex(ValueError, "Unknown set"):
            resolve("aws-standard", changed, self.sets)
        with self.assertRaisesRegex(ValueError, "Unknown profile"):
            resolve("unknown-profile", self.profiles, self.sets)

    def test_source_paths_cannot_escape_the_fixed_namespace(self):
        for path in ["../cloudtrail/x.json", "/cloudtrail/x.json", "cloudtrail/../x.json", "cloudtrail\\x.json", "other/x.json"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                source_blob(self.release["commit"], path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
