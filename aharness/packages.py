"""Offline package layer: manifest/lockfile parsers and observation merging (M2).

Supported file kinds (basename exact match, case sensitive):

  npm       manifest: package.json
            lock:     package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml
  pip       manifest: requirements.txt, requirements-*.txt, pyproject.toml, Pipfile
            lock:     poetry.lock, Pipfile.lock, uv.lock
  go        manifest: go.mod
  cargo     manifest: Cargo.toml
            lock:     Cargo.lock
  composer  manifest: composer.json
            lock:     composer.lock
  gem       manifest: Gemfile, *.gemspec
            lock:     Gemfile.lock

Every parser returns ``core.Observation`` rows (raw declared names, raw version
text).  A supported file that cannot be parsed raises
``core.ScanError(code="parse_error", path=path_display)``; an unsupported
basename yields ``[]``.  ``merge_observations`` turns observations into
deterministic ``core.Dependency`` rows.

Standard library only (``tomllib`` needs Python 3.11+).  No network, no
subprocess, no eval, no filesystem access outside ``parse_requirements_tree``.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from typing import Any, Callable, Iterable

from . import core

PARSER_VERSION: str = "pkg-1"
ECOSYSTEMS = ("npm", "pip", "go", "cargo", "composer", "gem")


# ---------------------------------------------------------------- helpers
def _parse_error(path: str, detail: str) -> core.ScanError:
    return core.ScanError(f"{path}: {detail}", path=path, code="parse_error")


def _basename(path_display: str) -> str:
    return path_display.replace("\\", "/").rsplit("/", 1)[-1]


def _obs(
    ecosystem: str,
    name: str,
    version: str,
    manifest: str,
    kind: str,
    *,
    direct: bool = True,
    exact: bool = False,
    source_type: str = "registry",
    public: bool | None = None,
    license: str = "",
) -> core.Observation:
    if public is None:
        public = source_type == "registry"
    return core.Observation(
        ecosystem=ecosystem,
        name=name,
        version=version,
        manifest=manifest,
        direct=bool(direct),
        exact=bool(exact),
        source_type=source_type,
        public=bool(public),
        license=license,
        kind=kind,
    )


def _json_load(text: str, path: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise _parse_error(path, f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise _parse_error(path, "JSON root must be an object")
    return data


def _toml_load(text: str, path: str) -> dict[str, Any]:
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, TypeError) as exc:
        raise _parse_error(path, f"invalid TOML: {exc}") from exc
    if not isinstance(data, dict):
        raise _parse_error(path, "TOML root must be a table")
    return data


_NPM_EXACT_RE = re.compile(r"^\d+\.\d+\.\d+([-+].*)?$")
_STRICT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_PIN_RE = re.compile(r"^(?:==\s*)?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._+-]*)?$")
_LOCK_VER_RE = re.compile(r"^v?\d[0-9A-Za-z.+!~_-]*$")
_LOOSE_VERSION_RE = re.compile(r"^v?\d")


def _looks_like_version(value: str) -> bool:
    return bool(_LOOSE_VERSION_RE.match(value or ""))


def _plain_version_exact(value: str) -> bool:
    """True for bare concrete pins: ``1.2.3``, ``1.2.3-rc1``, ``==1.2.3``."""
    return bool(_PIN_RE.match((value or "").strip()))


# ---------------------------------------------------------------- file kinds
_NPM_MANIFESTS = frozenset({"package.json"})
_NPM_LOCKS = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"})
_PIP_MANIFESTS = frozenset({"requirements.txt", "pyproject.toml", "Pipfile"})
_PIP_LOCKS = frozenset({"poetry.lock", "Pipfile.lock", "uv.lock"})
_GO_MANIFESTS = frozenset({"go.mod"})
_CARGO_MANIFESTS = frozenset({"Cargo.toml"})
_CARGO_LOCKS = frozenset({"Cargo.lock"})
_COMPOSER_MANIFESTS = frozenset({"composer.json"})
_COMPOSER_LOCKS = frozenset({"composer.lock"})
_GEM_MANIFESTS = frozenset({"Gemfile"})
_GEM_LOCKS = frozenset({"Gemfile.lock"})
_REQ_MANIFEST_RE = re.compile(r"^requirements-.*\.txt$")


def manifest_kind(path_display: str) -> tuple[str, str] | None:
    """Classify a manifest/lock basename into ``(ecosystem, "manifest"|"lock")``."""
    base = _basename(path_display)
    if base in _NPM_MANIFESTS:
        return ("npm", "manifest")
    if base in _NPM_LOCKS:
        return ("npm", "lock")
    if base in _PIP_MANIFESTS or _REQ_MANIFEST_RE.match(base):
        return ("pip", "manifest")
    if base in _PIP_LOCKS:
        return ("pip", "lock")
    if base in _GO_MANIFESTS:
        return ("go", "manifest")
    if base in _CARGO_MANIFESTS:
        return ("cargo", "manifest")
    if base in _CARGO_LOCKS:
        return ("cargo", "lock")
    if base in _COMPOSER_MANIFESTS:
        return ("composer", "manifest")
    if base in _COMPOSER_LOCKS:
        return ("composer", "lock")
    if base in _GEM_MANIFESTS or base.endswith(".gemspec"):
        return ("gem", "manifest")
    if base in _GEM_LOCKS:
        return ("gem", "lock")
    return None


# ================================================================ npm
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_PATH_PREFIXES = ("file:", "link:", "portal:")
_NPM_GIT_PREFIXES = ("git+", "git://", "github:", "gitlab:", "bitbucket:")
_NPM_HTTP_PREFIXES = ("http://", "https://")


def _npm_is_git_url(spec: str) -> bool:
    """``https://host/path/repo.git`` (optionally ``#ref``) counts as git."""
    if not spec.startswith(_NPM_HTTP_PREFIXES):
        return False
    bare = spec.split("#", 1)[0].split("?", 1)[0]
    return bare.lower().endswith(".git")


def _npm_classify(name: str, spec: str, path: str, kind: str) -> core.Observation:
    raw = spec.strip()
    if raw.startswith("npm:"):
        target = raw[4:].strip()
        at = target.rfind("@")
        if at > 0:
            tname, tver = target[:at], target[at + 1:]
        else:
            tname, tver = target, ""
        return _obs(
            "npm", tname, tver, path, kind,
            direct=True, exact=bool(_NPM_EXACT_RE.match(tver)),
            source_type="registry", public=True,
        )
    if raw.startswith("workspace:"):
        return _obs("npm", name, raw, path, kind, direct=True, exact=False,
                    source_type="workspace", public=False)
    if raw.startswith(_NPM_PATH_PREFIXES):
        return _obs("npm", name, raw, path, kind, direct=True, exact=False,
                    source_type="path", public=False)
    if raw.startswith(_NPM_GIT_PREFIXES) or _npm_is_git_url(raw):
        return _obs("npm", name, raw, path, kind, direct=True, exact=False,
                    source_type="git", public=False)
    if raw.startswith(_NPM_HTTP_PREFIXES):
        return _obs("npm", name, raw, path, kind, direct=True, exact=False,
                    source_type="url", public=False)
    return _obs(
        "npm", name, raw, path, kind,
        direct=True, exact=bool(_NPM_EXACT_RE.match(raw)),
        source_type="registry", public=True,
    )


def _npm_package_json(text: str, path: str) -> list[core.Observation]:
    data = _json_load(text, path)
    out: list[core.Observation] = []
    for section in _NPM_SECTIONS:
        table = data.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            raise _parse_error(path, f"{section} must be an object")
        for name, spec in table.items():
            if not isinstance(name, str) or not name:
                raise _parse_error(path, f"invalid dependency name in {section}")
            if not isinstance(spec, str):
                raise _parse_error(path, f"dependency {name!r} has a non-string spec")
            out.append(_npm_classify(name, spec, path, "manifest"))
    return out


def _npm_lock_packages(packages: dict[str, Any], path: str) -> list[core.Observation]:
    root = packages.get("")
    root_direct: set[str] = set()
    if isinstance(root, dict):
        for section in _NPM_SECTIONS:
            section_deps = root.get(section)
            if isinstance(section_deps, dict):
                root_direct.update(str(k) for k in section_deps.keys())
    out: list[core.Observation] = []
    for key, meta in packages.items():
        if key == "":
            continue
        if not isinstance(key, str):
            raise _parse_error(path, "package key must be a string")
        if not isinstance(meta, dict):
            raise _parse_error(path, f"packages entry {key!r} must be an object")
        if "node_modules/" in key:
            # the installed key is authoritative (nested installs end with the
            # innermost package name; aliases keep their installed name)
            name = key.rsplit("node_modules/", 1)[-1]
            top_level = key == "node_modules/" + name
        else:
            meta_name = meta.get("name")
            name = meta_name if isinstance(meta_name, str) and meta_name else key
            top_level = False
        version = meta.get("version") if isinstance(meta.get("version"), str) else ""
        license_val = meta.get("license") if isinstance(meta.get("license"), str) else ""
        resolved = meta.get("resolved") if isinstance(meta.get("resolved"), str) else ""
        if meta.get("link") is True:
            source, public, exact, version = "path", False, False, ""
        elif not top_level and "node_modules/" not in key:
            # workspace / local package directory entry
            source, public, exact = "path", False, False
        elif resolved.startswith("git+") or _npm_is_git_url(resolved):
            source, public = "git", False
            exact = _looks_like_version(version)
        elif resolved.startswith("file:") or resolved.startswith("link:"):
            source, public, exact = "path", False, False
        else:
            source, public, exact = "registry", True, bool(version)
        direct = bool(top_level and name in root_direct)
        out.append(_obs("npm", name, version, path, "lock", direct=direct, exact=exact,
                        source_type=source, public=public, license=license_val))
    return out


def _npm_lock_tree(tree: dict[str, Any], path: str) -> list[core.Observation]:
    out: list[core.Observation] = []

    def walk(entries: dict[str, Any], top: bool) -> None:
        for name, meta in entries.items():
            if not isinstance(name, str) or not name:
                raise _parse_error(path, "invalid dependency name")
            if not isinstance(meta, dict):
                raise _parse_error(path, f"dependency {name!r} must be an object")
            version = meta.get("version") if isinstance(meta.get("version"), str) else ""
            license_val = meta.get("license") if isinstance(meta.get("license"), str) else ""
            out.append(_obs("npm", name, version, path, "lock", direct=top,
                            exact=bool(version), source_type="registry", public=True,
                            license=license_val))
            sub = meta.get("dependencies")
            if sub is not None:
                if not isinstance(sub, dict):
                    raise _parse_error(path, f"dependencies of {name!r} must be an object")
                walk(sub, False)

    walk(tree, True)
    return out


def _npm_lock(text: str, path: str) -> list[core.Observation]:
    data = _json_load(text, path)
    raw_lv = data.get("lockfileVersion")
    if raw_lv is None:
        lv: int | None = None
    elif isinstance(raw_lv, bool):
        raise _parse_error(path, "invalid lockfileVersion")
    else:
        try:
            lv = int(raw_lv)
        except (TypeError, ValueError) as exc:
            raise _parse_error(path, f"invalid lockfileVersion: {raw_lv!r}") from exc
    packages = data.get("packages")
    tree = data.get("dependencies")
    if packages is not None and not isinstance(packages, dict):
        raise _parse_error(path, "packages must be an object")
    if tree is not None and not isinstance(tree, dict):
        raise _parse_error(path, "dependencies must be an object")
    if lv is not None and lv >= 2:
        if packages is None:
            raise _parse_error(path, "package-lock v2/v3 requires a packages map")
        return _npm_lock_packages(packages, path)
    if lv == 1:
        if tree is None:
            raise _parse_error(path, "package-lock v1 requires a dependencies tree")
        return _npm_lock_tree(tree, path)
    if packages is not None:
        return _npm_lock_packages(packages, path)
    if tree is not None:
        return _npm_lock_tree(tree, path)
    raise _parse_error(path, "unrecognized package-lock structure")


# ---------------------------------------------------------------- yarn.lock
def _split_npm_descriptor(spec: str) -> tuple[str, str] | None:
    """Split ``name@range`` (scoped names and ``foo@npm:bar@range`` aliases)."""
    if spec.startswith("@"):
        slash = spec.find("/")
        if slash < 0:
            return None
        at = spec.find("@", slash)
    else:
        at = spec.find("@")
    if at <= 0:
        return None
    name, rng = spec[:at].strip(), spec[at + 1:].strip()
    if not name:
        return None
    return name, rng


def _yarn_specs(header: str) -> list[tuple[str, str]]:
    header = header.strip()
    if len(header) >= 2 and header[0] == header[-1] and header[0] in "\"'":
        header = header[1:-1]
    specs: list[tuple[str, str]] = []
    for part in header.split(","):
        spec = part.strip().strip('"').strip("'").strip()
        if not spec:
            continue
        split = _split_npm_descriptor(spec)
        if split is not None:
            specs.append(split)
    return specs


_YARN_VERSION_RE = re.compile(r"""^\s+version:?\s+"?([^"\s]+)"?\s*$""")


def _yarn_lock(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []
    specs: list[tuple[str, str]] = []
    headers = 0
    saw_content = False
    block_has_specs = False
    block_has_version = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        saw_content = True
        if not raw[0].isspace():
            # A block header closes the previous entry block; it must have had
            # a version line.
            if block_has_specs and not block_has_version:
                raise _parse_error(path, "yarn.lock block has no version line")
            header = raw.strip()
            if header.endswith(":"):
                header = header[:-1]
            if header.strip().strip('"').strip("'") == "__metadata":
                specs = []
                block_has_specs = False
                block_has_version = False
                continue
            specs = _yarn_specs(header)
            block_has_specs = bool(specs)
            block_has_version = False
            if specs:
                headers += 1
            continue
        match = _YARN_VERSION_RE.match(raw)
        if not match or not specs or block_has_version:
            continue
        block_has_version = True
        version = match.group(1)
        name, rng = specs[0]
        low = rng.strip().lower()
        if low.startswith("workspace:"):
            source, public, exact = "workspace", False, False
        elif low.startswith(("file:", "link:", "portal:", "patch:")):
            source, public, exact = "path", False, False
        elif rng.startswith("npm:"):
            source, public, exact = "registry", True, bool(version)
        elif low.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or _npm_is_git_url(rng) or ".git" in low:
            source, public, exact = "git", False, _looks_like_version(version)
        elif low.startswith(("http://", "https://")):
            source, public, exact = "url", False, _looks_like_version(version)
        else:
            source, public, exact = "registry", True, bool(version)
        out.append(_obs("npm", name, version, path, "lock", direct=False, exact=exact,
                        source_type=source, public=public))
    if saw_content and headers == 0:
        raise _parse_error(path, "not a recognizable yarn.lock")
    if block_has_specs and not block_has_version:
        raise _parse_error(path, "yarn.lock block has no version line")
    if headers > 0 and not out:
        raise _parse_error(path, "yarn.lock has no version entries")
    return out


# ---------------------------------------------------------------- pnpm-lock.yaml
_PNPM_ENTRY_RE = re.compile(r"^((?:@[^/@\s]+/)?[^@/\s]+)@([^(\s]+)")
_PNPM_NONREGISTRY_PREFIXES = (
    "file:", "link:", "workspace:", "git+", "git://", "portal:",
    "http://", "https://",
)


def _pnpm_section_entry(
    raw: str, indent: int, path: str
) -> tuple[str, str] | str:
    """Parse one ``packages:``/``snapshots:`` entry header.

    Returns ``(name, version)``, ``"skip"`` for recognised non-registry
    entries (``file:``/``workspace:`` etc.), or ``"invalid"``.
    """
    body = raw[indent:].strip()
    if body.endswith(": {}") or body.endswith(":{}"):
        body = body.split(":", 1)[0].strip()
    elif body.endswith(":"):
        body = body[:-1].strip()
    else:
        return "invalid"
    key_text = body.strip("'\"")
    if key_text.startswith("/"):
        key_text = key_text[1:]
    match = _PNPM_ENTRY_RE.match(key_text)
    if not match:
        return "invalid"
    name, raw_version = match.group(1), match.group(2)
    if raw_version.lower().startswith(_PNPM_NONREGISTRY_PREFIXES):
        return "skip"
    version = raw_version.split("_", 1)[0]
    if not _LOCK_VER_RE.match(version):
        return "invalid"
    return name, version


def _pnpm_lock(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []
    seen: set[tuple[str, str]] = set()
    saw_version = False
    saw_section = False
    section: str | None = None
    entry_indent: int | None = None
    section_has_content = False
    for raw in text.splitlines():
        if "\t" in raw:
            raise _parse_error(path, "tab indentation is not valid pnpm-lock YAML")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw[0].isspace():
            if ":" not in raw:
                raise _parse_error(path, f"uninterpretable line: {raw[:60]!r}")
            key = raw.split(":", 1)[0].strip()
            if key == "lockfileVersion":
                saw_version = True
            if key in ("packages", "snapshots"):
                saw_section = True
                entry_indent = None
                section_has_content = False
            section = key
            continue
        if section not in ("packages", "snapshots"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if entry_indent is None:
            entry_indent = indent
        if indent < entry_indent:
            raise _parse_error(path, f"uninterpretable pnpm entry: {stripped[:60]!r}")
        if indent > entry_indent:
            # Properties nested under the current package entry.
            continue
        section_has_content = True
        parsed = _pnpm_section_entry(raw, indent, path)
        if parsed == "invalid":
            raise _parse_error(path, f"uninterpretable pnpm entry: {stripped[:60]!r}")
        if parsed == "skip":
            continue
        name, version = parsed
        if (name, version) in seen:
            continue
        seen.add((name, version))
        out.append(_obs("npm", name, version, path, "lock", direct=False, exact=True,
                        source_type="registry", public=True))
    if not text.strip():
        return []
    if not saw_version or not saw_section:
        raise _parse_error(path, "not a recognizable pnpm-lock.yaml")
    if section_has_content and not out:
        raise _parse_error(path, "pnpm-lock.yaml has no valid package entries")
    return out


# ================================================================ pip
def _strip_pip_comment(line: str) -> str:
    """Drop a pip comment (``#`` at line start or after whitespace)."""
    out: list[str] = []
    prev_ws = True
    for ch in line:
        if ch == "#" and prev_ws:
            break
        out.append(ch)
        prev_ws = ch.isspace()
    return "".join(out)


def _pip_logical_lines(text: str) -> list[str]:
    joined: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        joined.append(buf)
        buf = ""
    if buf:
        joined.append(buf)
    out: list[str] = []
    for line in joined:
        cleaned = _strip_pip_comment(line).strip()
        if cleaned:
            out.append(cleaned)
    return out


_INCLUDE_RE = re.compile(r"^(?:-r|--requirement)(?:=|\s+)(.+)$")
_PEP508_SPEC_RE = re.compile(
    r"^(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,]+(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[^\s,]+)*$"
)
_REQ_NAME_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*"
    r"(?:\[(?P<extras>[^\]]*)\])?\s*(?P<rest>.*)$"
)
_PIP_EQ_PIN_RE = re.compile(r"^==(?!=)\s*([^\s,]+)$")
_PIP_ARB_PIN_RE = re.compile(r"^===\s*([^\s,]+)$")
_URL_SCHEMES = ("http://", "https://", "git+", "git://", "hg+", "svn+", "bzr+", "ftp://")


def _pip_is_exact(rest: str) -> bool:
    match = _PIP_EQ_PIN_RE.match(rest)
    if match:
        return "*" not in match.group(1)
    return bool(_PIP_ARB_PIN_RE.match(rest))


def _include_target(line: str) -> str | None:
    match = _INCLUDE_RE.match(line)
    if match:
        return match.group(1).strip()
    return None


def _url_looks_git(url: str) -> bool:
    low = url.lower()
    if low.startswith(("git+", "git://", "github:")):
        return True
    bare = low.split("#", 1)[0].split("?", 1)[0]
    return bare.endswith(".git")


def _url_dep_name(url: str) -> str:
    """Best-effort name for a bare URL requirement: ``#egg=`` else last segment."""
    fragment = ""
    bare = url
    if "#" in url:
        bare, fragment = url.split("#", 1)
    for part in fragment.split("&"):
        if part.startswith("egg="):
            egg = part[4:].strip()
            if egg:
                return egg
    bare = bare.split("?", 1)[0].rstrip("/")
    segment = bare.rsplit("/", 1)[-1] if "/" in bare else bare
    if segment.lower().endswith(".git"):
        segment = segment[:-4]
    return segment


def _pip_url_dep(name: str, url: str, path: str, kind: str) -> core.Observation:
    source = "git" if _url_looks_git(url) else "url"
    return _obs("pip", name, "", path, kind, direct=True, exact=False,
                source_type=source, public=False)


_INLINE_OPTION_RE = re.compile(r"(?<=\s)-{1,2}[A-Za-z0-9][^\s]*")


def _parse_requirement_line(line: str, path: str, kind: str) -> core.Observation | None:
    """One comment-free, stripped requirements/PEP 508 line -> Observation."""
    if not line or line.startswith("-"):
        return None
    main = line.split(";", 1)[0].strip()
    main = _INLINE_OPTION_RE.sub("", main).strip()
    if not main:
        return None
    low = main.lower()
    if low.startswith(_URL_SCHEMES):
        name = _url_dep_name(main)
        if not name:
            return None
        return _pip_url_dep(name, main, path, kind)
    match = _REQ_NAME_RE.match(main)
    if not match:
        return None
    name = match.group("name")
    rest = (match.group("rest") or "").strip()
    if rest.startswith("@"):
        url = rest[1:].strip()
        if not url:
            return None
        return _pip_url_dep(name, url, path, kind)
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    if rest and not _PEP508_SPEC_RE.match(rest):
        return None
    return _obs("pip", name, rest, path, kind, direct=True, exact=_pip_is_exact(rest),
                source_type="registry", public=True)


def _pip_requirements(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []
    for line in _pip_logical_lines(text):
        obs = _parse_requirement_line(line, path, "manifest")
        if obs is not None:
            out.append(obs)
    return out


def _pep508_items(items: Any, path: str, label: str) -> list[core.Observation]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise _parse_error(path, f"{label} must be a list")
    out: list[core.Observation] = []
    for item in items:
        if not isinstance(item, str):
            raise _parse_error(path, f"{label} entries must be strings")
        obs = _parse_requirement_line(item.strip(), path, "manifest")
        if obs is not None:
            out.append(obs)
    return out


def _poetry_value_dep(name: str, value: Any, path: str) -> core.Observation:
    if isinstance(value, str):
        version = value.strip()
        return _obs("pip", name, version, path, "manifest", direct=True,
                    exact=_plain_version_exact(version), source_type="registry", public=True)
    if not isinstance(value, dict):
        raise _parse_error(path, f"unsupported poetry dependency value for {name!r}")
    version = value.get("version") if isinstance(value.get("version"), str) else ""
    if isinstance(value.get("git"), str):
        return _obs("pip", name, version, path, "manifest", direct=True, exact=False,
                    source_type="git", public=False)
    if isinstance(value.get("path"), str):
        return _obs("pip", name, version, path, "manifest", direct=True, exact=False,
                    source_type="path", public=False)
    if isinstance(value.get("url"), str):
        return _obs("pip", name, version, path, "manifest", direct=True, exact=False,
                    source_type="url", public=False)
    return _obs("pip", name, version, path, "manifest", direct=True,
                exact=_plain_version_exact(version), source_type="registry", public=True)


def _poetry_table(table: Any, path: str, label: str) -> list[core.Observation]:
    if table is None:
        return []
    if not isinstance(table, dict):
        raise _parse_error(path, f"{label} must be a table")
    out: list[core.Observation] = []
    for raw_name in sorted(table.keys()):
        name = raw_name
        if not isinstance(name, str) or not name:
            raise _parse_error(path, f"invalid dependency name in {label}")
        if name.lower() == "python":
            continue
        value = table[raw_name]
        if isinstance(value, list):
            for item in value:
                out.append(_poetry_value_dep(name, item, path))
        else:
            out.append(_poetry_value_dep(name, value, path))
    return out


def _pip_pyproject(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    out: list[core.Observation] = []
    project = data.get("project")
    if project is not None:
        if not isinstance(project, dict):
            raise _parse_error(path, "[project] must be a table")
        out.extend(_pep508_items(project.get("dependencies"), path, "project.dependencies"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in sorted(optional.keys()):
                out.extend(_pep508_items(optional.get(group), path,
                                         f"project.optional-dependencies.{group}"))
        elif optional is not None:
            out.extend(_pep508_items(optional, path, "project.optional-dependencies"))
    build_system = data.get("build-system")
    if build_system is not None:
        if not isinstance(build_system, dict):
            raise _parse_error(path, "[build-system] must be a table")
        out.extend(_pep508_items(build_system.get("requires"), path, "build-system.requires"))
    tool = data.get("tool")
    if tool is not None and not isinstance(tool, dict):
        raise _parse_error(path, "[tool] must be a table")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if poetry is not None:
        if not isinstance(poetry, dict):
            raise _parse_error(path, "[tool.poetry] must be a table")
        out.extend(_poetry_table(poetry.get("dependencies"), path, "tool.poetry.dependencies"))
        out.extend(_poetry_table(poetry.get("dev-dependencies"), path,
                                 "tool.poetry.dev-dependencies"))
        groups = poetry.get("group")
        if groups is not None:
            if not isinstance(groups, dict):
                raise _parse_error(path, "[tool.poetry.group] must be a table")
            for group_name in sorted(groups.keys()):
                group = groups[group_name]
                if not isinstance(group, dict):
                    raise _parse_error(path, f"tool.poetry.group.{group_name} must be a table")
                out.extend(_poetry_table(group.get("dependencies"), path,
                                         f"tool.poetry.group.{group_name}.dependencies"))
    return out


def _pip_poetry_lock(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    packages = data.get("package")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise _parse_error(path, "[[package]] must be an array of tables")
    out: list[core.Observation] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            raise _parse_error(path, "package entry must be a table")
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise _parse_error(path, "package entry missing name")
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        source = pkg.get("source")
        if source is None:
            out.append(_obs("pip", name, version, path, "lock", direct=False,
                            exact=bool(version), source_type="registry", public=True))
            continue
        if not isinstance(source, dict):
            raise _parse_error(path, "package.source must be a table")
        raw_type = source.get("type")
        stype = raw_type.lower() if isinstance(raw_type, str) else ""
        if stype == "git":
            kind, exact = "git", _looks_like_version(version)
        elif stype == "url":
            kind, exact = "url", _looks_like_version(version)
        elif stype in ("path", "directory", "file"):
            kind, exact = "path", False
        else:
            kind, exact = "unknown", False
        out.append(_obs("pip", name, version, path, "lock", direct=False, exact=exact,
                        source_type=kind, public=False))
    return out


def _pipfile_dep(name: str, value: Any, path: str) -> core.Observation:
    if isinstance(value, str):
        version = value.strip()
        return _obs("pip", name, version, path, "manifest", direct=True,
                    exact=_plain_version_exact(version), source_type="registry", public=True)
    if not isinstance(value, dict):
        raise _parse_error(path, f"unsupported Pipfile value for {name!r}")
    version = value.get("version") if isinstance(value.get("version"), str) else ""
    if isinstance(value.get("git"), str):
        return _obs("pip", name, version, path, "manifest", direct=True, exact=False,
                    source_type="git", public=False)
    if isinstance(value.get("path"), str) or isinstance(value.get("file"), str):
        return _obs("pip", name, version, path, "manifest", direct=True, exact=False,
                    source_type="path", public=False)
    return _obs("pip", name, version, path, "manifest", direct=True,
                exact=_plain_version_exact(version), source_type="registry", public=True)


def _pip_pipfile(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    out: list[core.Observation] = []
    for section in ("packages", "dev-packages"):
        table = data.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            raise _parse_error(path, f"[{section}] must be a table")
        for name in sorted(table.keys()):
            if not isinstance(name, str) or not name:
                raise _parse_error(path, f"invalid dependency name in [{section}]")
            out.append(_pipfile_dep(name, table[name], path))
    return out


def _pip_pipfile_lock(text: str, path: str) -> list[core.Observation]:
    data = _json_load(text, path)
    out: list[core.Observation] = []
    for section in ("default", "develop"):
        table = data.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            raise _parse_error(path, f"{section} must be an object")
        for name, meta in table.items():
            if not isinstance(name, str) or not name:
                raise _parse_error(path, f"invalid dependency name in {section}")
            if not isinstance(meta, dict):
                raise _parse_error(path, f"entry {name!r} must be an object")
            if isinstance(meta.get("git"), str):
                out.append(_obs("pip", name, "", path, "lock", direct=False, exact=False,
                                source_type="git", public=False))
                continue
            if isinstance(meta.get("path"), str):
                out.append(_obs("pip", name, "", path, "lock", direct=False, exact=False,
                                source_type="path", public=False))
                continue
            raw_version = meta.get("version")
            if not isinstance(raw_version, str):
                continue
            version = raw_version.strip()
            if version.startswith("==="):
                version = version[3:].strip()
            elif version.startswith("=="):
                version = version[2:].strip()
            if not version:
                continue
            out.append(_obs("pip", name, version, path, "lock", direct=False, exact=True,
                            source_type="registry", public=True))
    return out


def _pip_uv_lock(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    packages = data.get("package")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise _parse_error(path, "[[package]] must be an array of tables")
    out: list[core.Observation] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            raise _parse_error(path, "package entry must be a table")
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise _parse_error(path, "package entry missing name")
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        source = pkg.get("source")
        if source is None:
            kind, exact, public = "registry", bool(version), True
        elif not isinstance(source, dict):
            raise _parse_error(path, "package.source must be a table")
        elif any(k in source for k in ("editable", "virtual", "path", "directory")):
            kind, exact, public = "path", False, False
        elif "git" in source:
            kind, exact, public = "git", _looks_like_version(version), False
        elif "url" in source:
            kind, exact, public = "url", _looks_like_version(version), False
        else:
            kind, exact, public = "registry", bool(version), True
        out.append(_obs("pip", name, version, path, "lock", direct=False, exact=exact,
                        source_type=kind, public=public))
    return out


# ================================================================ go
_GO_REQ_RE = re.compile(r"^(\S+)\s+(v[0-9][0-9A-Za-z.+~_-]*)(?:\s*//\s*(.*))?$")


def _go_require_line(line: str, path: str) -> core.Observation | None:
    match = _GO_REQ_RE.match(line)
    if not match:
        return None
    module, version, comment = match.group(1), match.group(2), match.group(3) or ""
    comment_tokens = comment.strip().split()
    indirect = bool(comment_tokens) and comment_tokens[0] == "indirect"
    return _obs("go", module, version, path, "manifest", direct=not indirect, exact=True,
                source_type="registry", public=True)


def _go_mod(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []
    block: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if block is not None:
            if line.startswith(")"):
                block = None
                continue
            if block == "skip" or not line or line.startswith("//"):
                continue
            obs = _go_require_line(line, path)
            if obs is not None:
                out.append(obs)
            continue
        if not line or line.startswith("//"):
            continue
        match = re.match(r"^([a-z]+)\b(.*)$", line)
        if not match:
            continue
        keyword, rest = match.group(1), match.group(2).strip()
        if keyword == "require":
            if rest.startswith("("):
                if ")" in rest:
                    continue
                block = "require"
            else:
                obs = _go_require_line(rest, path)
                if obs is not None:
                    out.append(obs)
        elif keyword in ("replace", "exclude", "retract"):
            if rest.startswith("(") and ")" not in rest:
                block = "skip"
    if block is not None:
        raise _parse_error(path, "unterminated block")
    return out


# ================================================================ cargo
def _cargo_exact(version: str) -> bool:
    return bool(re.match(r"^=\s*\d+\.\d+\.\d+([-+].*)?$", version or ""))


def _cargo_dep(key: str, value: Any, path: str) -> core.Observation:
    if isinstance(value, str):
        version = value.strip()
        return _obs("cargo", key, version, path, "manifest", direct=True,
                    exact=_cargo_exact(version), source_type="registry", public=True)
    if not isinstance(value, dict):
        raise _parse_error(path, f"unsupported dependency value for {key!r}")
    package = value.get("package")
    name = package if isinstance(package, str) and package else key
    version = value.get("version") if isinstance(value.get("version"), str) else ""
    if value.get("workspace") is True:
        return _obs("cargo", name, version, path, "manifest", direct=True, exact=False,
                    source_type="workspace", public=False)
    if isinstance(value.get("git"), str):
        return _obs("cargo", name, version, path, "manifest", direct=True, exact=False,
                    source_type="git", public=False)
    if isinstance(value.get("path"), str):
        return _obs("cargo", name, version, path, "manifest", direct=True, exact=False,
                    source_type="path", public=False)
    return _obs("cargo", name, version, path, "manifest", direct=True,
                exact=_cargo_exact(version), source_type="registry", public=True)


def _cargo_table(table: Any, path: str, label: str) -> list[core.Observation]:
    if table is None:
        return []
    if not isinstance(table, dict):
        raise _parse_error(path, f"{label} must be a table")
    out: list[core.Observation] = []
    for name in sorted(table.keys()):
        if not isinstance(name, str) or not name:
            raise _parse_error(path, f"invalid dependency name in {label}")
        out.append(_cargo_dep(name, table[name], path))
    return out


def _cargo_toml(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    out: list[core.Observation] = []
    out.extend(_cargo_table(data.get("dependencies"), path, "dependencies"))
    out.extend(_cargo_table(data.get("dev-dependencies"), path, "dev-dependencies"))
    out.extend(_cargo_table(data.get("build-dependencies"), path, "build-dependencies"))
    workspace = data.get("workspace")
    if workspace is not None:
        if not isinstance(workspace, dict):
            raise _parse_error(path, "[workspace] must be a table")
        out.extend(_cargo_table(workspace.get("dependencies"), path, "workspace.dependencies"))
    target = data.get("target")
    if target is not None:
        if not isinstance(target, dict):
            raise _parse_error(path, "[target] must be a table")
        for cfg in sorted(target.keys()):
            table = target[cfg]
            if not isinstance(table, dict):
                raise _parse_error(path, f"target.{cfg} must be a table")
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                out.extend(_cargo_table(table.get(section), path, f"target.{cfg}.{section}"))
    return out


def _cargo_lock(text: str, path: str) -> list[core.Observation]:
    data = _toml_load(text, path)
    packages = data.get("package")
    if packages is None:
        packages = []
    if not isinstance(packages, list):
        raise _parse_error(path, "[[package]] must be an array of tables")
    out: list[core.Observation] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            raise _parse_error(path, "package entry must be a table")
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise _parse_error(path, "package entry missing name")
        version = pkg.get("version") if isinstance(pkg.get("version"), str) else ""
        source = pkg.get("source")
        if source is None:
            kind, exact, public = "path", False, False
        elif isinstance(source, str):
            if source.startswith(("registry+", "sparse+")):
                kind, exact, public = "registry", bool(version), True
            elif source.startswith("git+"):
                kind, exact, public = "git", _looks_like_version(version), False
            else:
                kind, exact, public = "unknown", False, False
        else:
            raise _parse_error(path, "package.source must be a string")
        out.append(_obs("cargo", name, version, path, "lock", direct=False, exact=exact,
                        source_type=kind, public=public))
    return out


# ================================================================ composer
_COMPOSER_PLATFORM_EXACT = frozenset({
    "php", "composer", "composer-plugin-api", "composer-runtime-api",
})
_COMPOSER_PLATFORM_PREFIXES = ("php-", "ext-", "lib-")


def _composer_is_platform(name: str) -> bool:
    low = name.lower()
    if low in _COMPOSER_PLATFORM_EXACT:
        return True
    return low.startswith(_COMPOSER_PLATFORM_PREFIXES)


def _composer_json(text: str, path: str) -> list[core.Observation]:
    data = _json_load(text, path)
    out: list[core.Observation] = []
    for section in ("require", "require-dev"):
        table = data.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            raise _parse_error(path, f"{section} must be an object")
        for name, constraint in table.items():
            if not isinstance(name, str) or not name:
                raise _parse_error(path, f"invalid package name in {section}")
            if _composer_is_platform(name):
                continue
            if not isinstance(constraint, str):
                raise _parse_error(path, f"constraint for {name!r} must be a string")
            version = constraint.strip()
            low = version.lower()
            if low.startswith("dev-") or low.endswith("-dev"):
                source, public, exact = "git", False, False
            elif low.startswith(("git@", "git://", "github:")) or low.endswith(".git"):
                source, public, exact = "git", False, False
            elif low.startswith(("http://", "https://")):
                source, public, exact = "url", False, False
            elif _STRICT_SEMVER_RE.match(version):
                source, public, exact = "registry", True, True
            else:
                source, public, exact = "registry", True, False
            out.append(_obs("composer", name, version, path, "manifest", direct=True,
                            exact=exact, source_type=source, public=public))
    return out


def _composer_lock(text: str, path: str) -> list[core.Observation]:
    data = _json_load(text, path)
    out: list[core.Observation] = []
    for section in ("packages", "packages-dev"):
        items = data.get(section)
        if items is None:
            continue
        if not isinstance(items, list):
            raise _parse_error(path, f"{section} must be an array")
        for meta in items:
            if not isinstance(meta, dict):
                raise _parse_error(path, f"{section} entries must be objects")
            name = meta.get("name")
            if not isinstance(name, str) or not name:
                raise _parse_error(path, f"{section} entry missing name")
            version = meta.get("version") if isinstance(meta.get("version"), str) else ""
            raw_license = meta.get("license")
            if isinstance(raw_license, list):
                license_val = "/".join(str(x) for x in raw_license if isinstance(x, str))
            elif isinstance(raw_license, str):
                license_val = raw_license
            else:
                license_val = ""
            dist = meta.get("dist") if isinstance(meta.get("dist"), dict) else {}
            low = version.lower()
            if dist.get("type") == "path":
                source, public, exact = "path", False, False
            elif low.startswith("dev-") or low.endswith("-dev"):
                source, public, exact = "git", False, False
            else:
                source, public, exact = "registry", True, bool(version)
            out.append(_obs("composer", name, version, path, "lock", direct=False,
                            exact=exact, source_type=source, public=public, license=license_val))
    return out


# ================================================================ gem
def _strip_ruby_comment(line: str) -> str:
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _needs_continuation(text: str) -> bool:
    stripped = text.rstrip()
    if stripped.endswith(","):
        return True
    quote: str | None = None
    depth = 0
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        i += 1
    return quote is not None or depth > 0


def _ruby_logical_lines(text: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = _strip_ruby_comment(raw).strip()
        if not line:
            continue
        buf = f"{buf} {line}".strip() if buf else line
        if _needs_continuation(buf):
            continue
        out.append(buf)
        buf = ""
    if buf:
        out.append(buf)
    return out


def _split_ruby_args(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in ")]}":
            depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return [p for p in parts if p]


def _unquote(token: str) -> str | None:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    return None


_GEM_KW_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", re.S)


def _gemfile(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []
    for line in _ruby_logical_lines(text):
        match = re.match(r"^gem\b(.*)$", line)
        if not match:
            continue
        rest = match.group(1).strip()
        if rest.startswith("(") and rest.endswith(")"):
            rest = rest[1:-1].strip()
        args = _split_ruby_args(rest)
        if not args:
            continue
        name = _unquote(args[0])
        if not name:
            continue
        version = ""
        version_seen = False
        source, public = "registry", True
        for arg in args[1:]:
            kw = _GEM_KW_RE.match(arg)
            if kw is not None:
                key = kw.group(1).lower()
                if key in ("git", "github", "bitbucket", "gitlab"):
                    source, public = "git", False
                elif key == "path":
                    source, public = "path", False
                continue
            quoted = _unquote(arg)
            if quoted is not None and not version_seen:
                version = quoted.strip()
                version_seen = True
        exact = bool(_STRICT_SEMVER_RE.match(version)) if source == "registry" else False
        out.append(_obs("gem", name, version, path, "manifest", direct=True, exact=exact,
                        source_type=source, public=public))
    return out


_GEMSPEC_DEP_RE = re.compile(
    r"""add_(?:(?:runtime|development)_)?dependency\s*\(?\s*["']([^"']+)["']\s*(?:,\s*["']([^"']+)["']\s*)?"""
)


def _gemspec(text: str, path: str) -> list[core.Observation]:
    out: list[core.Observation] = []

    def emit(buf: str) -> None:
        for match in _GEMSPEC_DEP_RE.finditer(buf):
            name = match.group(1).strip()
            if not name:
                continue
            version = (match.group(2) or "").strip()
            out.append(_obs("gem", name, version, path, "manifest", direct=True,
                            exact=bool(_STRICT_SEMVER_RE.match(version)),
                            source_type="registry", public=True))

    buf = ""
    for raw in text.splitlines():
        line = _strip_ruby_comment(raw).strip()
        if not line:
            continue
        buf = f"{buf} {line}".strip() if buf else line
        if _needs_continuation(buf):
            continue
        emit(buf)
        buf = ""
    if buf:
        emit(buf)
    return out


_GEM_PLATFORM_RE = re.compile(
    r"-(?:x86|x64|x86_64|arm|aarch64|arm64|java|jruby|universal|mingw|mswin|darwin|linux|"
    r"ruby|truffleruby|windows|cygwin|freebsd)\S*$"
)


def _gemfile_lock(text: str, path: str) -> list[core.Observation]:
    lines = text.splitlines()
    direct_names: set[str] = set()
    section: str | None = None
    for raw in lines:
        if raw and not raw[0].isspace():
            section = raw.strip()
            continue
        if section == "DEPENDENCIES":
            stripped = raw.strip()
            if not stripped:
                continue
            stripped = stripped.rstrip("!").strip()
            match = re.match(r"^([^\s(!]+)", stripped)
            if match:
                direct_names.add(match.group(1))

    out: list[core.Observation] = []
    seen: set[tuple[str, str, str]] = set()
    section = None
    in_specs = False
    for raw in lines:
        if not raw.strip():
            continue
        if not raw[0].isspace():
            section = raw.strip()
            in_specs = False
            continue
        stripped = raw.strip()
        if stripped == "specs:":
            in_specs = True
            continue
        if not in_specs or section not in ("GEM", "GIT", "PATH"):
            continue
        match = re.match(r"^ {4}([^\s(]+) \(([^)]+)\)\s*$", raw)
        if not match:
            continue
        name = match.group(1)
        raw_version = match.group(2).strip()
        version = _GEM_PLATFORM_RE.sub("", raw_version) or raw_version
        if (section, name, version) in seen:
            continue  # same gem listed once per platform variant
        seen.add((section, name, version))
        if section == "GEM":
            source, public, exact = "registry", True, bool(version)
        elif section == "GIT":
            source, public = "git", False
            exact = _looks_like_version(version)
        else:
            source, public, exact = "path", False, False
        out.append(_obs("gem", name, version, path, "lock", direct=name in direct_names,
                        exact=exact, source_type=source, public=public))
    return out


# ================================================================ dispatch
_PARSERS: dict[str, Callable[[str, str], list[core.Observation]]] = {
    "package.json": _npm_package_json,
    "package-lock.json": _npm_lock,
    "npm-shrinkwrap.json": _npm_lock,
    "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock,
    "pyproject.toml": _pip_pyproject,
    "Pipfile": _pip_pipfile,
    "poetry.lock": _pip_poetry_lock,
    "Pipfile.lock": _pip_pipfile_lock,
    "uv.lock": _pip_uv_lock,
    "go.mod": _go_mod,
    "Cargo.toml": _cargo_toml,
    "Cargo.lock": _cargo_lock,
    "composer.json": _composer_json,
    "composer.lock": _composer_lock,
    "Gemfile": _gemfile,
    "Gemfile.lock": _gemfile_lock,
}


def parse_manifest(path_display: str, raw: bytes) -> list[core.Observation]:
    """Parse one manifest/lockfile's bytes into observations.

    Unsupported basenames return ``[]``.  A supported file that cannot be
    parsed raises ``core.ScanError(code="parse_error", path=path_display)``.
    """
    if manifest_kind(path_display) is None:
        return []
    if not isinstance(raw, (bytes, bytearray)):
        raise _parse_error(path_display, "raw content must be bytes")
    base = _basename(path_display)
    try:
        text = bytes(raw).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise _parse_error(path_display, f"not valid UTF-8: {exc}") from exc
    try:
        if base == "requirements.txt" or _REQ_MANIFEST_RE.match(base):
            return _pip_requirements(text, path_display)
        if base.endswith(".gemspec"):
            return _gemspec(text, path_display)
        parser = _PARSERS.get(base)
        if parser is None:
            return []
        return parser(text, path_display)
    except core.ScanError:
        raise
    except Exception as exc:  # malformed content must never escape as a crash
        raise _parse_error(path_display, f"parse failure: {exc}") from exc


# ================================================================ requirements tree
def parse_requirements_tree(
    root_dir: str,
    display_path: str,
    *,
    max_include_depth: int = 3,
) -> list[core.Observation]:
    """Parse a pip requirements file and its ``-r``/``--requirement`` includes.

    Includes must stay inside ``root_dir`` (lexically and through symlinks),
    may not be URLs, and may not nest deeper than ``max_include_depth``.
    """
    root_abs = os.path.abspath(root_dir)
    root_real = os.path.realpath(root_abs)
    root_prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
    out: list[core.Observation] = []
    visited: set[str] = set()

    def display_for(path_abs: str) -> str:
        return os.path.relpath(path_abs, root_abs).replace(os.sep, "/")

    def check_inside(path_abs: str, spec: str, current_display: str) -> str:
        try:
            lexical = os.path.relpath(path_abs, root_abs)
            if lexical == os.pardir or lexical.startswith(os.pardir + os.sep) or os.path.isabs(lexical):
                raise core.ScanError(
                    f"{current_display}: include {spec!r} escapes the requirements root",
                    path=spec, code="unsupported_include",
                )
            real = os.path.realpath(path_abs)
        except core.ScanError:
            raise
        except (ValueError, UnicodeError, OSError) as exc:
            raise core.ScanError(
                f"{current_display}: invalid include path {spec!r}: {exc}",
                path=spec, code="unsupported_include",
            ) from exc
        if real != root_real and not real.startswith(root_prefix):
            raise core.ScanError(
                f"{current_display}: include {spec!r} resolves outside the requirements root",
                path=spec, code="unsupported_include",
            )
        return display_for(path_abs)

    def process(file_abs: str, display: str, depth: int) -> None:
        try:
            real = os.path.realpath(file_abs)
        except (ValueError, UnicodeError, OSError) as exc:
            raise _parse_error(display, f"invalid requirements path: {exc}") from exc
        if real in visited:
            return
        visited.add(real)
        try:
            with open(file_abs, "rb") as handle:
                raw = handle.read()
        except (OSError, ValueError, UnicodeError) as exc:
            raise _parse_error(display, f"cannot read requirements file: {exc}") from exc
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise _parse_error(display, f"not valid UTF-8: {exc}") from exc
        for line in _pip_logical_lines(text):
            target = _include_target(line)
            if target is None:
                obs = _parse_requirement_line(line, display, "manifest")
                if obs is not None:
                    out.append(obs)
                continue
            if target.lower().startswith(_URL_SCHEMES) or "://" in target:
                raise core.ScanError(
                    f"{display}: URL include {target!r} is not supported",
                    path=target, code="unsupported_include",
                )
            if os.path.isabs(target):
                raise core.ScanError(
                    f"{display}: absolute include {target!r} is not supported",
                    path=target, code="unsupported_include",
                )
            joined = os.path.normpath(os.path.join(os.path.dirname(file_abs), target))
            target_display = check_inside(joined, target, display)
            if depth + 1 > max_include_depth:
                raise core.ScanError(
                    f"{display}: include depth exceeds max_include_depth={max_include_depth}",
                    path=target_display, code="include_depth",
                )
            process(joined, target_display, depth + 1)

    if os.path.isabs(display_path):
        start_abs = os.path.normpath(display_path)
        start_display = display_for(start_abs)
    else:
        start_abs = os.path.normpath(os.path.join(root_abs, display_path))
        start_display = display_for(start_abs)
    check_inside(start_abs, display_path, display_path)
    process(start_abs, start_display, 0)
    return out


# ================================================================ merge
def normalize_name(ecosystem: str, name: str) -> str:
    """Normalise a package name per ecosystem (npm/composer lowercase, pip PEP 503)."""
    if ecosystem == "npm":
        return name.lower()
    if ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "composer":
        return name.lower()
    return name


def _observation_sort_key(obs: core.Observation) -> tuple[Any, ...]:
    return (
        obs.kind,
        obs.manifest,
        obs.version,
        obs.name,
        bool(obs.direct),
        bool(obs.exact),
        obs.source_type,
        bool(obs.public),
        obs.license,
    )


def merge_observations(observations: Iterable[core.Observation]) -> list[core.Dependency]:
    """Merge observations into deterministic, sorted ``core.Dependency`` rows."""
    groups: dict[tuple[str, str], list[core.Observation]] = {}
    for obs in observations:
        if not isinstance(obs, core.Observation):
            raise TypeError("merge_observations expects core.Observation instances")
        key = (obs.ecosystem, normalize_name(obs.ecosystem, obs.name))
        groups.setdefault(key, []).append(obs)

    deps: list[core.Dependency] = []
    for key in sorted(groups.keys()):
        ecosystem, name = key
        items = sorted(groups[key], key=_observation_sort_key)
        exact_versions = sorted(
            {o.version.lstrip("=").strip() for o in items if o.exact and o.version.lstrip("=").strip()}
        )
        resolved = list(exact_versions)
        exact_version = exact_versions[0] if len(exact_versions) == 1 else None
        if exact_version is not None:
            providers = [
                o for o in items
                if o.exact and o.version.lstrip("=").strip() == exact_version
            ]
            providers.sort(key=lambda o: (0 if o.kind == "manifest" else 1, o.manifest, o.name))
            chosen = providers[0]
            version, manifest = exact_version, chosen.manifest
        else:
            manifest_obs = [o for o in items if o.kind == "manifest"]
            if manifest_obs:
                version, manifest = manifest_obs[0].version, manifest_obs[0].manifest
            else:
                version, manifest = items[0].version, items[0].manifest
        direct = any(o.direct for o in items)
        non_registry = sorted({o.source_type for o in items if o.source_type != "registry"})
        source_type = non_registry[0] if non_registry else "registry"
        public = source_type == "registry"
        licenses = sorted(o.license for o in items if o.license)
        license_val = licenses[0] if licenses else ""
        deps.append(
            core.Dependency(
                name=name,
                ecosystem=ecosystem,
                manifest=manifest,
                version=version,
                direct=direct,
                exact_version=exact_version,
                resolved=resolved,
                license=license_val,
                public=public,
                source_type=source_type,
                observations=[o.as_dict() for o in items],
            )
        )
    return deps
