"""Shallow cloning, Syft CycloneDX SBOM generation, and manifest direct-dep parsing."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from .config import RepoTarget
from .models import PackageKey, SBOMPackage, normalize_package_name, parse_purl

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_GO_REQUIRE_LINE_RE = re.compile(r"^([^\s]+)\s+([^\s]+)(?:\s+//\s*(indirect))?")


def find_syft_binary() -> str:
    found = shutil.which("syft")
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / "syft"
    if local_bin.is_file():
        return str(local_bin)
    raise RuntimeError("syft binary not found in PATH or ~/.local/bin/syft")


def clone_repo_shallow(
    target: RepoTarget, repos_dir: Path, refresh: bool = False
) -> tuple[Path, str]:
    """Shallow-clone target repo (--depth 1) and return (repo_path, commit_sha)."""
    repos_dir.mkdir(parents=True, exist_ok=True)
    dest = repos_dir / target.slug
    if dest.exists() and refresh:
        shutil.rmtree(dest)

    if not dest.exists():
        cmd = [
            "git",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            target.clone_url,
            str(dest),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"git clone failed for {target.repo}: {res.stderr.strip()}")

    sha_res = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return dest, sha_res.stdout.strip()


def generate_cyclonedx_sbom(
    repo_path: Path,
    output_path: Path,
    manifest_hint: str = "",
    refresh: bool = False,
) -> Path:
    """Run Syft to emit a CycloneDX JSON SBOM for the root manifest (or repo dir)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.is_file() and not refresh:
        return output_path

    # Scanning the explicit root lockfile avoids pulling in unrelated nested
    # sub-projects (e.g., docs/package-lock.json or tutorials/*/go.mod).
    target_path = repo_path / manifest_hint if manifest_hint else None
    if target_path is not None and target_path.is_file():
        syft_source = f"file:{target_path}"
    else:
        syft_source = f"dir:{repo_path}"

    syft_bin = find_syft_binary()
    cmd = [syft_bin, syft_source, "-o", f"cyclonedx-json={output_path}", "-q"]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"syft failed for {syft_source}: {res.stderr.strip()}")
    return output_path


def _extract_locations(component: dict) -> list[str]:
    locs: list[str] = []
    for prop in component.get("properties") or []:
        name = str(prop.get("name", ""))
        if name.startswith("syft:location:") and name.endswith(":path"):
            val = str(prop.get("value", "")).strip()
            if val and val not in locs:
                locs.append(val)
    return locs


def _read_root_package_names(repo_path: Path, ecosystem: str) -> set[str]:
    names: set[str] = set()
    if ecosystem == "pypi":
        pyproject = repo_path / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                proj_name = data.get("project", {}).get("name")
                if proj_name:
                    names.add(normalize_package_name("pypi", str(proj_name)))
            except (OSError, tomllib.TOMLDecodeError):
                pass
    elif ecosystem == "npm":
        pkg_json = repo_path / "package.json"
        if pkg_json.is_file():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8"))
                pkg_name = data.get("name")
                if pkg_name:
                    names.add(normalize_package_name("npm", str(pkg_name)))
            except (OSError, ValueError):
                pass
    elif ecosystem == "go":
        go_mod = repo_path / "go.mod"
        if go_mod.is_file():
            for line in go_mod.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if stripped.startswith("module "):
                    names.add(stripped.split(None, 1)[1].strip())
                    break
    return names


def parse_direct_manifest_names(repo_path: Path, ecosystem: str) -> set[str]:
    """Parse direct (depth=1) dependency names from the root repository manifests."""
    direct: set[str] = set()

    if ecosystem == "npm":
        pkg_json = repo_path / "package.json"
        if pkg_json.is_file():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8"))
                # Syft excludes npm devDependencies by default when scanning package-lock.json,
                # so match direct names to runtime/optional dependencies only.
                for section in ("dependencies", "optionalDependencies"):
                    block = data.get(section)
                    if isinstance(block, dict):
                        for dep_name in block:
                            direct.add(normalize_package_name("npm", str(dep_name)))
            except (OSError, ValueError):
                pass
        return direct

    if ecosystem == "go":
        go_mod = repo_path / "go.mod"
        if not go_mod.is_file():
            return direct
        in_require = False
        for raw_line in go_mod.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            candidate = ""
            if in_require:
                candidate = line
            elif line.startswith("require "):
                candidate = line[len("require ") :].strip()
            if not candidate:
                continue
            m = _GO_REQUIRE_LINE_RE.match(candidate)
            if m and m.group(3) != "indirect":
                direct.add(normalize_package_name("go", m.group(1)))
        return direct

    if ecosystem == "pypi":
        pyproject = repo_path / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                req_lists: list[list] = []
                proj = data.get("project") or {}
                if isinstance(proj.get("dependencies"), list):
                    req_lists.append(proj["dependencies"])
                opt = proj.get("optional-dependencies") or {}
                if isinstance(opt, dict):
                    for items in opt.values():
                        if isinstance(items, list):
                            req_lists.append(items)
                groups = data.get("dependency-groups") or {}
                if isinstance(groups, dict):
                    for items in groups.values():
                        if isinstance(items, list):
                            req_lists.append(items)
                for reqs in req_lists:
                    for item in reqs:
                        if isinstance(item, str):
                            m = _REQ_NAME_RE.match(item)
                            if m:
                                direct.add(normalize_package_name("pypi", m.group(1)))
            except (OSError, tomllib.TOMLDecodeError):
                pass

        for req_file in sorted(repo_path.glob("requirements*.txt")):
            for raw_line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "git+", "http://", "https://")):
                    continue
                m = _REQ_NAME_RE.match(line)
                if m:
                    direct.add(normalize_package_name("pypi", m.group(1)))
        return direct

    return direct


def parse_go_mod_indirect_names(repo_path: Path) -> set[str]:
    """Return Go module paths explicitly marked '// indirect' in root go.mod."""
    indirect: set[str] = set()
    go_mod = repo_path / "go.mod"
    if not go_mod.is_file():
        return indirect
    in_require = False
    for raw_line in go_mod.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        candidate = (
            line
            if in_require
            else (line[len("require ") :].strip() if line.startswith("require ") else "")
        )
        if not candidate:
            continue
        m = _GO_REQUIRE_LINE_RE.match(candidate)
        if m and m.group(3) == "indirect":
            indirect.add(normalize_package_name("go", m.group(1)))
    return indirect


def parse_cyclonedx_sbom(
    sbom_path: Path,
    repo_path: Path,
    target_ecosystem: str,
) -> tuple[dict[PackageKey, SBOMPackage], list[tuple[PackageKey, PackageKey]], set[str], set[str]]:
    """Parse Syft CycloneDX JSON into packages, SBOM edges, direct names, and indirect names."""
    doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    root_names = _read_root_package_names(repo_path, target_ecosystem)

    packages: dict[PackageKey, SBOMPackage] = {}
    ref_to_key: dict[str, PackageKey] = {}

    for comp in doc.get("components") or []:
        purl = str(comp.get("purl", "")).strip()
        parsed = parse_purl(purl)
        if not parsed:
            continue
        eco, name, version = parsed
        if eco != target_ecosystem:
            continue
        if eco == "go" and name == "stdlib":
            continue
        if name in root_names:
            continue

        key = PackageKey(ecosystem=eco, name=name, version=version)
        bom_ref = str(comp.get("bom-ref", "")).strip()
        locs = _extract_locations(comp)
        if key not in packages:
            packages[key] = SBOMPackage(key=key, bom_ref=bom_ref, purl=purl, locations=locs)
        else:
            existing = packages[key]
            for loc in locs:
                if loc not in existing.locations:
                    existing.locations.append(loc)
        if bom_ref:
            ref_to_key[bom_ref] = key

    edges: list[tuple[PackageKey, PackageKey]] = []
    for dep in doc.get("dependencies") or []:
        src_ref = str(dep.get("ref", "")).strip()
        src_key = ref_to_key.get(src_ref)
        if not src_key:
            continue
        for dst_ref in dep.get("dependsOn") or []:
            dst_key = ref_to_key.get(str(dst_ref).strip())
            if dst_key and dst_key != src_key:
                edges.append((src_key, dst_key))

    direct_names = parse_direct_manifest_names(repo_path, target_ecosystem)
    direct_names -= root_names
    indirect_names = parse_go_mod_indirect_names(repo_path) if target_ecosystem == "go" else set()
    indirect_names -= root_names
    indirect_names -= direct_names
    return packages, edges, direct_names, indirect_names
