"""Stage a complete Prism release. The publishing job never executes its artifacts."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["workspace"]["package"]["version"]
TAG = "v" + VERSION
NOTES = ROOT / "docs/releases" / (TAG + ".md")
DIST = ROOT / "dist"
PACKAGES = ("macos-universal.tar.gz", "linux-x86_64.tar.gz", "linux-arm64.tar.gz",
            "windows-x86_64.zip", "src.tar.gz")
CONTEXT = "prism/immutable-" + TAG


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def api(repo, path, method="GET", **body):
    args = ["gh", "api", "--method", method, f"repos/{repo}/{path}"]
    if body:
        args.extend(["--input", "-"])
    return json.loads(subprocess.check_output(args, text=True, input=json.dumps(body) if body else None))


def policy(repo):
    """Only a repository administrator can always read this setting."""
    result = subprocess.run(["gh", "api", f"repos/{repo}/immutable-releases"],
                            text=True, capture_output=True)
    if result.returncode == 0:
        return json.loads(result.stdout).get("enabled") is True
    if "(HTTP 403)" in result.stderr and "Resource not accessible by integration" in result.stderr:
        return None
    raise SystemExit(f"Cannot confirm immutable releases. {result.stderr.strip()}")


def preflight(repo):
    """Record the administrator's check for this exact version and commit."""
    sha = run("git", "rev-parse", "HEAD")
    require(api(repo, "commits/main")["sha"] == sha, "Check out the published main commit first.")
    require(policy(repo), "Enable immutable releases in the repository settings first.")
    api(repo, f"statuses/{sha}", "POST", context=CONTEXT, state="success",
        description=f"Verified GitHub immutable releases for {TAG}")
    print(f"Verified {repo} {TAG} at {sha}. Push the tag from this commit.")


def check_policy(repo, sha, rehearsal=False):
    enabled = policy(repo)
    if enabled is None:
        # GITHUB_TOKEN has no Administration permission. Never put an admin PAT in CI.
        # The combined status endpoint omits the creator. List newest-first records.
        states = api(repo, f"commits/{sha}/statuses?per_page=100")
        latest = next((s for s in states if s["context"] == CONTEXT), None)
        if rehearsal and latest is None:
            print("No admin preflight for this rehearsal. A tag push will require one.")
            return
        require(latest and latest["state"] == "success", "Run the administrator preflight first.")
        creator = latest["creator"]["login"]
        require(api(repo, f"collaborators/{creator}/permission")["permission"] == "admin",
                "The preflight must be recorded by a repository administrator.")
        checked = datetime.fromisoformat(latest["created_at"].replace("Z", "+00:00"))
        require(0 <= (datetime.now(timezone.utc) - checked).total_seconds() < 86400,
                "Administrator preflight expired. Repeat it for this commit and rerun the job.")
        print(f"Using {creator}'s admin preflight for {TAG} at {sha}.")
    else:
        require(enabled, "Release immutability is disabled.")


def local_assets(directory):
    expected = {f"prism-{VERSION}-{package}" for package in PACKAGES}
    files = {f.name: f for f in directory.iterdir()}
    require(files.keys() == expected | {"SHA256SUMS"}, "Missing or unexpected files in release.")
    require(all(f.is_file() and not f.is_symlink() and f.stat().st_size for f in files.values()),
            "Expected nonempty regular files.")
    sums = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    lines = files["SHA256SUMS"].read_text("ascii").splitlines()
    require(sorted(lines) == sorted(f"{sums[name]}  {name}" for name in expected),
            "SHA256SUMS must cover exactly the five archives.")
    return {name: (path.stat().st_size, "sha256:" + sums[name]) for name, path in files.items()}


def verify_assets(release, expected, partial=False):
    assets = release["assets"]
    actual = {a["name"]: (a["size"], a["digest"]) for a in assets}
    require(len(assets) == len(actual) and all(a["state"] == "uploaded" for a in assets),
            "Found duplicate or unfinished uploads.")
    require(actual.items() <= expected.items() and (partial or actual == expected),
            "GitHub release files, sizes or SHA-256 digests do not match. Refusing to overwrite.")
    return sorted(expected.keys() - actual.keys())


def check_tag(repo, sha):
    ref = api(repo, f"git/ref/tags/{TAG}")["object"]
    if ref["type"] == "tag":
        ref = api(repo, "git/tags/" + ref["sha"])["object"]
    require(ref["type"] == "commit" and ref["sha"] == sha, "Tag no longer points to the tested commit.")


def publish(repo, sha):
    expected = local_assets(DIST)
    check_tag(repo, sha)
    check_policy(repo, sha)
    # A retry may finish an existing draft, never replace an asset or edit a published release.
    pages = json.loads(run("gh", "api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    matches = [r for page in pages for r in page if r["tag_name"] == TAG]
    require(len(matches) <= 1, "Multiple releases have this tag.")
    notes = NOTES.read_text("utf-8")
    title = "Prism " + VERSION
    if matches:
        release = matches[0]
        require(release["author"]["login"] == "github-actions[bot]" and release["draft"]
                and release["target_commitish"] == sha and release["name"] == title
                and release["body"].strip() == notes.strip(), "Release exists or draft differs.")
    else:
        release = api(repo, "releases", "POST", tag_name=TAG, target_commitish=sha,
                      name=title, body=notes, draft=True, prerelease=False)
    path = f"releases/{release['id']}"
    require(release["draft"], "Expected a draft.")
    missing = verify_assets(release, expected, partial=True)
    if missing:
        subprocess.run(["gh", "release", "upload", TAG, "--repo", repo,
                        *(str(DIST / name) for name in missing)], check=True)
    draft = api(repo, path)
    require(draft["draft"] and draft["tag_name"] == TAG and not draft["prerelease"],
            "The draft changed during upload.")
    verify_assets(draft, expected)
    check_policy(repo, sha)
    check_tag(repo, sha)
    api(repo, path, "PATCH", draft=False, make_latest="true")
    published = api(repo, path)
    require(published["immutable"] is True and not published["draft"] and published["tag_name"] == TAG,
            "GitHub did not return a published immutable release.")
    verify_assets(published, expected)
    check_tag(repo, sha)
    print(published["html_url"])
    for delay in (0, 5, 10, 20, 30, 60):
        if delay:
            time.sleep(delay)
        if subprocess.run(["gh", "release", "verify", TAG, "--repo", repo]).returncode == 0:
            return
    raise SystemExit("Release published, but GitHub release attestation verification failed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "preflight", "check", "publish"])
    args = parser.parse_args()
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", VERSION),
            "Only stable X.Y.Z versions can be released.")
    require(NOTES.is_file() and NOTES.read_text("utf-8").strip(), f"Missing release notes for {TAG}")
    if args.command == "check":
        print("Validated assets:", *sorted(local_assets(DIST)), sep="\n")
    elif args.command == "preflight":
        preflight(run("gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"))
    else:
        repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
        require(run("git", "rev-parse", "HEAD") == sha, "Checkout does not match the run.")
        push = os.environ["GITHUB_EVENT_NAME"] == "push"
        if push:
            require(os.environ["GITHUB_REF"] == "refs/tags/" + TAG, "Tag and Cargo version differ.")
        if args.command == "plan":
            if push:
                check_tag(repo, sha)
                require(api(repo, f"compare/{sha}...main")["merge_base_commit"]["sha"] == sha,
                        "The tagged commit is not on main.")
            check_policy(repo, sha, rehearsal=not push)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                print("tag=" + TAG, file=output)
        else:
            require(push, "Manual rehearsals cannot publish.")
            publish(repo, sha)


if __name__ == "__main__":
    main()
