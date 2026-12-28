"""Offline tests for the gates in the release workflow. No token or network."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name)
        lines = []
        for package in release.PACKAGES:
            name = f"prism-{release.VERSION}-{package}"
            data = package.encode()
            (self.dist / name).write_bytes(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        self.manifest = self.dist / "SHA256SUMS"
        self.manifest.write_text("".join(lines), encoding="ascii")
        self.expected = release.local_assets(self.dist)
        self.assets = [dict(name=n, size=s, digest=d, state="uploaded")
                       for n, (s, d) in self.expected.items()]

    def test_local_files_and_manifest(self):
        self.assertEqual(len(self.expected), 6)
        manifest = self.manifest.read_bytes()
        for invalid in [manifest + manifest.splitlines(keepends=True)[0], manifest[1:], b""]:
            self.manifest.write_bytes(invalid)
            with self.assertRaises(SystemExit):
                release.local_assets(self.dist)
        self.manifest.write_bytes(manifest)
        extra = self.dist / "unexpected"
        extra.write_bytes(b"test")
        with self.assertRaises(SystemExit):
            release.local_assets(self.dist)
        extra.unlink()
        archive = next(self.dist.glob("*.zip"))
        archive.write_bytes(b"different")
        with self.assertRaises(SystemExit):
            release.local_assets(self.dist)
        archive.unlink()
        with self.assertRaises(SystemExit):
            release.local_assets(self.dist)

    def test_only_partial_drafts_may_have_missing_assets(self):
        self.assertEqual(release.verify_assets({"assets": self.assets}, self.expected), [])
        subset = {"assets": self.assets[1:]}
        self.assertEqual(release.verify_assets(subset, self.expected, partial=True),
                         [self.assets[0]["name"]])
        with self.assertRaises(SystemExit):
            release.verify_assets(subset, self.expected)
        for change in (dict(state="new"), dict(name="extra"), dict(digest=None),
                       dict(size=1000), dict(name=self.assets[1]["name"])):
            files = [dict(self.assets[0], **change)] + self.assets[1:]
            with self.assertRaises(SystemExit):
                release.verify_assets({"assets": files}, self.expected, partial=True)

    @patch.object(release, "policy", return_value=None)
    @patch.object(release, "api")
    def test_approval_must_match_commit_version_age_and_actor(self, api, _policy):
        now = datetime.now(timezone.utc) - timedelta(minutes=1)
        record = dict(context=release.CONTEXT, state="success", creator=dict(login="owner"),
                      created_at=now.isoformat())
        for records, permission in [
            ([], "admin"),
            ([dict(record, context="previous")], "admin"),
            ([dict(record, state="failure"), record], "admin"),
            ([dict(record, created_at=(now - timedelta(days=1)).isoformat())], "admin"),
            ([record], "write"),
        ]:
            api.side_effect = [records, {"permission": permission}]
            with self.assertRaises(SystemExit):
                release.check_policy("owner/prism", "sha")
        api.side_effect = [[record], {"permission": "admin"}]
        release.check_policy("owner/prism", "sha")
        self.assertIn("commits/sha/statuses", api.call_args_list[-2].args[1])

    @patch.object(release, "api")
    def test_lightweight_and_annotated_tags(self, api):
        obj = {"object": {"sha": "commit", "type": "commit"}}
        api.side_effect = [obj, {"object": {"sha": "t", "type": "tag"}}, obj, obj]
        release.check_tag("owner/prism", "commit")
        release.check_tag("owner/prism", "commit")
        with self.assertRaises(SystemExit):
            release.check_tag("owner/prism", "moved")

    def test_publisher_requires_complete_draft_and_immutable_result(self):
        for failure in ("missing", "moved", "published", "disabled", "mutable", None):
            with self.subTest(failure=failure):
                events = []
                draft = dict(id=1, tag_name=release.TAG, draft=True, assets=[], prerelease=False)
                existing = [dict(draft, draft=False, author=dict(login="github-actions[bot]"))]

                def api(repo, path, method="GET", **body):
                    if path.startswith("git/ref/"):
                        sha = "moved" if failure == "moved" and "upload" in events else "sha"
                        return dict(object=dict(type="commit", sha=sha))
                    if method == "POST":
                        self.assertEqual(path, "releases")
                        self.assertTrue(body["draft"])
                        events.append("draft")
                    if method == "PATCH":
                        self.assertEqual(path, "releases/1")
                        self.assertFalse(body["draft"])
                        events.append("publish")
                        draft.update(draft=False, immutable=failure != "mutable", html_url="url")
                    return draft

                def gh(args, **kwargs):
                    self.assertNotIn("--clobber", args)
                    events.append(args[2])
                    if args[2] == "upload":
                        draft["assets"] = self.assets[1:] if failure == "missing" else self.assets
                    return subprocess.CompletedProcess(args, 0)

                pages = [existing] if failure == "published" else [[]]
                with (patch.object(release, "DIST", self.dist),
                      patch.object(release, "api", side_effect=api),
                      patch.object(release, "policy", side_effect=[True, failure != "disabled"]),
                      patch.object(release, "run", return_value=json.dumps(pages)),
                      patch.object(subprocess, "run", side_effect=gh)):
                    if failure:
                        with self.assertRaises(SystemExit):
                            release.publish("owner/prism", "sha")
                        if failure != "mutable":
                            self.assertNotIn("publish", events)
                        self.assertNotIn("verify", events)
                    else:
                        release.publish("owner/prism", "sha")
                        self.assertEqual(events, ["draft", "upload", "publish", "verify"])


if __name__ == "__main__":
    unittest.main()
