"""Tests for aharness.packages (M2, owner W2-1)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from aharness import core, packages


def parse(path: str, text: str | bytes) -> list[core.Observation]:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return packages.parse_manifest(path, raw)


def make_obs(
    ecosystem: str,
    name: str,
    version: str,
    manifest: str,
    *,
    direct: bool = True,
    exact: bool = False,
    source_type: str = "registry",
    public: bool | None = None,
    license: str = "",
    kind: str = "manifest",
) -> core.Observation:
    if public is None:
        public = source_type == "registry"
    return core.Observation(
        ecosystem=ecosystem,
        name=name,
        version=version,
        manifest=manifest,
        direct=direct,
        exact=exact,
        source_type=source_type,
        public=public,
        license=license,
        kind=kind,
    )


class PkgCase(unittest.TestCase):
    maxDiff = None

    def one(self, observations, name, version=None):
        matches = [
            o for o in observations
            if o.name == name and (version is None or o.version == version)
        ]
        self.assertEqual(
            len(matches), 1,
            msg=f"expected exactly one {name!r}/{version!r}, got {[(o.name, o.version) for o in observations]}",
        )
        return matches[0]

    def names(self, observations):
        return [o.name for o in observations]

    def scan_error(self, fn, *, code="parse_error", path=None):
        with self.assertRaises(core.ScanError) as ctx:
            fn()
        err = ctx.exception
        self.assertEqual(err.code, code)
        self.assertEqual(err.exit_code, core.ExitCode.SCAN_OR_COVERAGE)
        self.assertEqual(int(err.exit_code), 4)
        if path is not None:
            self.assertEqual(err.path, path)
        return err


# ====================================================================== constants / kinds
class TestConstantsAndKinds(PkgCase):
    def test_parser_version_and_ecosystems(self):
        self.assertEqual(packages.PARSER_VERSION, "pkg-1")
        self.assertEqual(packages.ECOSYSTEMS, ("npm", "pip", "go", "cargo", "composer", "gem"))

    def test_manifest_kind_all_supported_basenames(self):
        cases = {
            "package.json": ("npm", "manifest"),
            "package-lock.json": ("npm", "lock"),
            "npm-shrinkwrap.json": ("npm", "lock"),
            "yarn.lock": ("npm", "lock"),
            "pnpm-lock.yaml": ("npm", "lock"),
            "requirements.txt": ("pip", "manifest"),
            "requirements-dev.txt": ("pip", "manifest"),
            "requirements-prod.txt": ("pip", "manifest"),
            "pyproject.toml": ("pip", "manifest"),
            "Pipfile": ("pip", "manifest"),
            "poetry.lock": ("pip", "lock"),
            "Pipfile.lock": ("pip", "lock"),
            "uv.lock": ("pip", "lock"),
            "go.mod": ("go", "manifest"),
            "Cargo.toml": ("cargo", "manifest"),
            "Cargo.lock": ("cargo", "lock"),
            "composer.json": ("composer", "manifest"),
            "composer.lock": ("composer", "lock"),
            "Gemfile": ("gem", "manifest"),
            "Gemfile.lock": ("gem", "lock"),
            "my-gem.gemspec": ("gem", "manifest"),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(packages.manifest_kind(name), expected)
                self.assertEqual(packages.manifest_kind("sub/dir/" + name), expected)

    def test_manifest_kind_unsupported(self):
        for name in (
            "go.sum", "README.md", "package.json.bak", "Package.json", "cargo.toml",
            "requirements-dev.toml", "Gemfile.lock.orig", "gemspec", ".gemspecx",
            "npm-shrinkwrap.json.tmp", "yarn.lock.bak", "Pipfile.lock.json",
        ):
            with self.subTest(name=name):
                self.assertIsNone(packages.manifest_kind(name))

    def test_manifest_kind_is_case_sensitive(self):
        self.assertIsNone(packages.manifest_kind("PACKAGE.JSON"))
        self.assertIsNone(packages.manifest_kind("Pipfile.Lock"))
        self.assertIsNone(packages.manifest_kind("GEMFILE"))

    def test_manifest_kind_windows_separators(self):
        self.assertEqual(packages.manifest_kind("sub\\dir\\package.json"), ("npm", "manifest"))

    def test_unsupported_basename_returns_empty(self):
        self.assertEqual(packages.parse_manifest("go.sum", b"example.com/a v1.0.0 h1:x\n"), [])
        self.assertEqual(packages.parse_manifest("README.md", b"not json {{{"), [])
        self.assertEqual(packages.parse_manifest("Package.json", b"not json {{{"), [])


# ====================================================================== normalize_name
class TestNormalizeName(PkgCase):
    def test_npm_lowercases(self):
        self.assertEqual(packages.normalize_name("npm", "Lodash"), "lodash")
        self.assertEqual(packages.normalize_name("npm", "@Scope/Pkg"), "@scope/pkg")

    def test_pip_pep503(self):
        self.assertEqual(packages.normalize_name("pip", "Foo_Bar"), "foo-bar")
        self.assertEqual(packages.normalize_name("pip", "Foo.Bar"), "foo-bar")
        self.assertEqual(packages.normalize_name("pip", "foo--__bar"), "foo-bar")
        self.assertEqual(packages.normalize_name("pip", "requests_toolbelt"), "requests-toolbelt")
        self.assertEqual(packages.normalize_name("pip", "PyYAML"), "pyyaml")

    def test_composer_lowercases(self):
        self.assertEqual(packages.normalize_name("composer", "Monolog/Monolog"), "monolog/monolog")

    def test_go_cargo_gem_keep_raw(self):
        self.assertEqual(packages.normalize_name("go", "github.com/Foo/Bar"), "github.com/Foo/Bar")
        self.assertEqual(packages.normalize_name("cargo", "Foo_Bar"), "Foo_Bar")
        self.assertEqual(packages.normalize_name("gem", "Foo_Bar"), "Foo_Bar")


# ====================================================================== npm
PACKAGE_JSON = """{
  "name": "demo",
  "version": "1.0.0",
  "license": "MIT",
  "dependencies": {
    "lodash": "4.17.21",
    "react": "^18.2.0",
    "left-pad": "~1.3.0",
    "any": "*",
    "next": "latest",
    "bounded": ">=1.0.0 <2.0.0",
    "pre": "1.2.3-beta.1",
    "local-lib": "file:../local-lib",
    "linked-lib": "link:../linked",
    "portal-lib": "portal:../portal",
    "ws-lib": "workspace:*",
    "git-dep": "git+https://github.com/example/git-dep.git#v1",
    "gh-dep": "github:example/gh-dep",
    "gitproto": "git://github.com/example/gitproto.git",
    "gl-dep": "gitlab:example/gl-dep",
    "bb-dep": "bitbucket:example/bb-dep",
    "giturl": "https://github.com/example/giturl.git",
    "tarball": "https://example.com/tarball-1.0.0.tgz",
    "aliased": "npm:lodash@^4.17.21",
    "scoped-alias": "npm:@scope/pkg@1.0.0"
  },
  "devDependencies": {
    "jest": "^29.0.0"
  },
  "optionalDependencies": {
    "fsevents": "^2.3.0"
  },
  "peerDependencies": {
    "react-dom": ">=18"
  }
}
"""

PACKAGE_LOCK_V3 = """{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "demo",
      "version": "1.0.0",
      "dependencies": {"lodash": "^4.17.20"},
      "devDependencies": {"@scope/pkg": "^1.0.0"}
    },
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "license": "MIT"
    },
    "node_modules/@scope/pkg": {"version": "1.2.3"},
    "node_modules/foo": {"version": "2.0.0", "license": "BSD-2-Clause"},
    "node_modules/foo/node_modules/bar": {"version": "0.5.0"},
    "node_modules/@scope/a/node_modules/@scope/b": {"version": "9.9.9"},
    "node_modules/mylib": {"resolved": "packages/mylib", "link": true},
    "packages/mylib": {"name": "mylib", "version": "0.3.0"},
    "node_modules/gitdep": {
      "version": "1.0.0",
      "resolved": "git+https://github.com/example/gitdep.git#abc123"
    }
  }
}
"""


class TestNpmPackageJson(PkgCase):
    def setUp(self):
        self.obs = parse("web/package.json", PACKAGE_JSON)

    def test_pins_and_ranges(self):
        lodash = self.one(self.obs, "lodash", "4.17.21")
        self.assertEqual((lodash.ecosystem, lodash.version, lodash.kind), ("npm", "4.17.21", "manifest"))
        self.assertEqual((lodash.direct, lodash.exact, lodash.source_type, lodash.public), (True, True, "registry", True))
        self.assertEqual(lodash.manifest, "web/package.json")
        react = self.one(self.obs, "react")
        self.assertEqual((react.version, react.exact, react.source_type, react.public), ("^18.2.0", False, "registry", True))
        self.assertEqual(self.one(self.obs, "left-pad").version, "~1.3.0")
        self.assertEqual(self.one(self.obs, "bounded").version, ">=1.0.0 <2.0.0")
        self.assertEqual(self.one(self.obs, "bounded").exact, False)
        pre = self.one(self.obs, "pre")
        self.assertEqual((pre.version, pre.exact), ("1.2.3-beta.1", True))

    def test_tags_and_wildcards(self):
        for name, version in (("any", "*"), ("next", "latest")):
            with self.subTest(name=name):
                dep = self.one(self.obs, name)
                self.assertEqual((dep.version, dep.exact, dep.source_type, dep.public), (version, False, "registry", True))

    def test_path_specs(self):
        for name, version in (
            ("local-lib", "file:../local-lib"),
            ("linked-lib", "link:../linked"),
            ("portal-lib", "portal:../portal"),
        ):
            with self.subTest(name=name):
                dep = self.one(self.obs, name)
                self.assertEqual((dep.version, dep.source_type, dep.public, dep.exact), (version, "path", False, False))

    def test_workspace_spec(self):
        dep = self.one(self.obs, "ws-lib")
        self.assertEqual((dep.version, dep.source_type, dep.public), ("workspace:*", "workspace", False))

    def test_git_specs(self):
        for name in ("git-dep", "gh-dep", "gitproto", "gl-dep", "bb-dep", "giturl"):
            with self.subTest(name=name):
                dep = self.one(self.obs, name)
                self.assertEqual((dep.source_type, dep.public, dep.exact), ("git", False, False))

    def test_tarball_url_spec(self):
        dep = self.one(self.obs, "tarball")
        self.assertEqual((dep.version, dep.source_type, dep.public, dep.exact),
                         ("https://example.com/tarball-1.0.0.tgz", "url", False, False))

    def test_npm_alias_uses_target_name(self):
        self.assertNotIn("aliased", self.names(self.obs))
        self.assertNotIn("scoped-alias", self.names(self.obs))
        lodash_alias = [o for o in self.obs if o.name == "lodash" and o.version == "^4.17.21"]
        self.assertEqual(len(lodash_alias), 1)
        dep = lodash_alias[0]
        self.assertEqual((dep.source_type, dep.public, dep.exact), ("registry", True, False))
        scoped = self.one(self.obs, "@scope/pkg")
        self.assertEqual((scoped.version, scoped.exact, scoped.source_type, scoped.public),
                         ("1.0.0", True, "registry", True))

    def test_all_sections_are_direct(self):
        targets = {
            "lodash": "4.17.21",
            "jest": "^29.0.0",
            "fsevents": "^2.3.0",
            "react-dom": ">=18",
        }
        for name, version in targets.items():
            with self.subTest(name=name):
                self.assertTrue(self.one(self.obs, name, version).direct)

    def test_root_license_is_not_attached(self):
        self.assertTrue(all(o.license == "" for o in self.obs))

    def test_broken_json_raises_scan_error(self):
        self.scan_error(lambda: parse("package.json", '{"dependencies": '), path="package.json")

    def test_non_object_json_raises_scan_error(self):
        self.scan_error(lambda: parse("package.json", "[1, 2, 3]"), path="package.json")

    def test_non_dict_dependencies_raises_scan_error(self):
        self.scan_error(lambda: parse("package.json", '{"dependencies": []}'), path="package.json")

    def test_non_string_spec_raises_scan_error(self):
        self.scan_error(lambda: parse("package.json", '{"dependencies": {"a": 1}}'), path="package.json")

    def test_null_section_is_tolerated(self):
        obs = parse("package.json", '{"dependencies": null, "devDependencies": {"a": "1.0.0"}}')
        self.assertEqual(self.names(obs), ["a"])


class TestNpmPackageLock(PkgCase):
    def setUp(self):
        self.obs = parse("package-lock.json", PACKAGE_LOCK_V3)

    def test_root_entry_is_skipped(self):
        self.assertNotIn("", self.names(self.obs))
        self.assertNotIn("demo", self.names(self.obs))
        # the workspace directory entry is local, not the root
        mylib = self.one(self.obs, "mylib", "0.3.0")
        self.assertEqual(mylib.source_type, "path")

    def test_direct_from_root_dependencies(self):
        lodash = self.one(self.obs, "lodash")
        self.assertEqual((lodash.version, lodash.exact, lodash.direct), ("4.17.21", True, True))
        scoped = self.one(self.obs, "@scope/pkg")
        self.assertEqual((scoped.version, scoped.direct, scoped.exact), ("1.2.3", True, True))
        self.assertEqual((scoped.kind, scoped.ecosystem), ("lock", "npm"))

    def test_transitive_entries_are_not_direct(self):
        foo = self.one(self.obs, "foo")
        self.assertEqual((foo.version, foo.direct, foo.exact), ("2.0.0", False, True))
        bar = self.one(self.obs, "bar")
        self.assertEqual((bar.version, bar.direct), ("0.5.0", False))
        self.assertNotIn("node_modules/foo/node_modules/bar", self.names(self.obs))
        nested_scoped = self.one(self.obs, "@scope/b")
        self.assertEqual((nested_scoped.version, nested_scoped.direct), ("9.9.9", False))

    def test_license_recorded_when_string(self):
        self.assertEqual(self.one(self.obs, "lodash").license, "MIT")
        self.assertEqual(self.one(self.obs, "foo").license, "BSD-2-Clause")
        self.assertEqual(self.one(self.obs, "@scope/pkg").license, "")

    def test_link_entry_is_path_without_version(self):
        mylib_link = [o for o in self.obs if o.name == "mylib" and o.source_type == "path" and o.version == ""]
        self.assertEqual(len(mylib_link), 1)
        dep = mylib_link[0]
        self.assertEqual((dep.public, dep.exact, dep.direct), (False, False, False))

    def test_git_resolved_entry(self):
        dep = self.one(self.obs, "gitdep")
        self.assertEqual((dep.version, dep.source_type, dep.public, dep.exact), ("1.0.0", "git", False, True))

    def test_shrinkwrap_uses_same_parser(self):
        obs = parse("npm-shrinkwrap.json", PACKAGE_LOCK_V3)
        self.assertEqual(self.one(obs, "lodash").manifest, "npm-shrinkwrap.json")
        self.assertEqual(self.one(obs, "lodash").kind, "lock")
        self.assertEqual(packages.manifest_kind("npm-shrinkwrap.json"), ("npm", "lock"))

    def test_lockfile_v1_tree(self):
        text = json.dumps({
            "name": "demo",
            "lockfileVersion": 1,
            "dependencies": {
                "a": {
                    "version": "1.0.0",
                    "dependencies": {
                        "b": {
                            "version": "2.0.0",
                            "dependencies": {"c": {"version": "3.0.0"}},
                        }
                    },
                },
                "d": {"version": "4.0.0", "dev": True},
            },
        })
        obs = parse("package-lock.json", text)
        a = self.one(obs, "a")
        self.assertEqual((a.version, a.exact, a.direct), ("1.0.0", True, True))
        b = self.one(obs, "b")
        self.assertEqual((b.version, b.exact, b.direct), ("2.0.0", True, False))
        c = self.one(obs, "c")
        self.assertEqual((c.version, c.exact, c.direct), ("3.0.0", True, False))
        d = self.one(obs, "d")
        self.assertEqual((d.version, d.direct), ("4.0.0", True))

    def test_lockfile_v2_packages_and_v1_tree_prefers_packages(self):
        text = json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "": {"dependencies": {"a": "^1.0"}},
                "node_modules/a": {"version": "1.2.0"},
            },
            "dependencies": {"a": {"version": "1.2.0"}},
        })
        obs = parse("package-lock.json", text)
        self.assertEqual(len(obs), 1)
        self.assertEqual((obs[0].name, obs[0].version, obs[0].direct), ("a", "1.2.0", True))

    def test_broken_json_raises_scan_error(self):
        self.scan_error(lambda: parse("package-lock.json", '{"packages": {'), path="package-lock.json")

    def test_missing_structure_raises_scan_error(self):
        self.scan_error(
            lambda: parse("package-lock.json", json.dumps({"name": "demo", "lockfileVersion": 3})),
            path="package-lock.json",
        )
        self.scan_error(
            lambda: parse("package-lock.json", json.dumps({"name": "demo"})),
            path="package-lock.json",
        )


YARN_V1 = '''# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/code-frame@^7.29.7":
  version "7.29.7"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.29.7.tgz#f2fb"
  dependencies:
    js-tokens "^4.0.0"

lodash@^4.17.0, lodash@^4.17.20:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#b44a"

mylib@git+https://github.com/me/mylib.git:
  version "1.0.0"
  resolved "git+https://github.com/me/mylib.git#abc"

localdep@file:../localdep:
  version "0.1.0"
'''

YARN_BERRY = '''__metadata:
  version: 10
  cacheKey: 10c0

"@babel/core@npm:^7.20.0":
  version: 7.29.13
  resolution: "@babel/core@npm:7.29.13"
  dependencies:
    "@babel/code-frame": "npm:^7.29.7"
  languageName: node

"chalk@npm:^5.0.0, chalk@npm:^5.3.0":
  version: 5.3.0
  resolution: "chalk@npm:5.3.0"
  languageName: node

"t@workspace:.":
  version: 0.0.0-use.local
  resolution: "t@workspace:."
  languageName: unknown
'''


class TestNpmYarnLock(PkgCase):
    def test_yarn_v1(self):
        obs = parse("yarn.lock", YARN_V1)
        scoped = self.one(obs, "@babel/code-frame")
        self.assertEqual((scoped.version, scoped.exact, scoped.direct, scoped.kind, scoped.ecosystem),
                         ("7.29.7", True, False, "lock", "npm"))
        lodash = self.one(obs, "lodash")
        self.assertEqual((lodash.version, lodash.exact, lodash.direct), ("4.17.20", True, False))
        self.assertEqual((lodash.source_type, lodash.public), ("registry", True))
        mylib = self.one(obs, "mylib")
        self.assertEqual((mylib.version, mylib.source_type, mylib.public), ("1.0.0", "git", False))
        localdep = self.one(obs, "localdep")
        self.assertEqual((localdep.source_type, localdep.public), ("path", False))
        # sub-dependency lines (js-tokens) are not entries
        self.assertNotIn("js-tokens", self.names(obs))

    def test_yarn_berry(self):
        obs = parse("yarn.lock", YARN_BERRY)
        self.assertNotIn("__metadata", self.names(obs))
        self.assertNotIn("cacheKey", self.names(obs))
        babel = self.one(obs, "@babel/core")
        self.assertEqual((babel.version, babel.exact, babel.direct), ("7.29.13", True, False))
        self.assertEqual((babel.source_type, babel.public), ("registry", True))
        chalk = self.one(obs, "chalk")
        self.assertEqual((chalk.version, chalk.exact), ("5.3.0", True))
        ws = self.one(obs, "t")
        self.assertEqual((ws.source_type, ws.public, ws.direct), ("workspace", False, False))

    def test_empty_yarn_lock_is_empty(self):
        self.assertEqual(parse("yarn.lock", ""), [])
        self.assertEqual(parse("yarn.lock", "# yarn lockfile v1\n"), [])

    def test_yarn_alias_descriptor(self):
        obs = parse("yarn.lock", '"foo@npm:bar@^1.0.0":\n  version: 1.2.3\n')
        dep = self.one(obs, "foo")
        self.assertEqual((dep.version, dep.source_type, dep.public, dep.exact), ("1.2.3", "registry", True, True))
        self.assertNotIn("foo@npm:bar", self.names(obs))

    def test_garbage_yarn_lock_raises_scan_error(self):
        self.scan_error(lambda: parse("yarn.lock", "this is not a lockfile\n"), path="yarn.lock")
        self.scan_error(lambda: parse("yarn.lock", '{"json": "object"}'), path="yarn.lock")

    def test_truncated_yarn_lock_raises_scan_error(self):
        self.scan_error(
            lambda: parse("yarn.lock", 'lodash@^4.17.0:\n  resolved "https://example.com"\n'),
            path="yarn.lock",
        )


PNPM_V9 = '''lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: ^4.17.0
        version: 4.17.21
    devDependencies:
      jest:
        specifier: ^29.0.0
        version: 29.7.0

packages:

  '@babel/core@7.29.13':
    resolution: {integrity: sha512-x}
    engines: {node: '>=6.9.0'}

  lodash@4.17.21:
    resolution: {integrity: sha512-y}

  react-dom@18.3.1(react@18.2.0):
    resolution: {integrity: sha512-z}

snapshots:

  lodash@4.17.21: {}
  react-dom@18.3.1(react@18.2.0):
    dependencies:
      react: 18.2.0
'''

PNPM_V6 = '''lockfileVersion: '6.0'

dependencies:
  '@scope/name':
    specifier: ^1.2.3
    version: 1.2.3(peer@1.0.0)

packages:

  /@scope/name@1.2.3(peer@1.0.0):
    resolution: {integrity: sha512-a}
    dev: false

  /oldpkg@0.1.0_peer@2.0.0:
    resolution: {integrity: sha512-b}
    dev: false

  /linkpkg@file:../local:
    resolution: {directory: ../local, type: directory}
'''


class TestNpmPnpmLock(PkgCase):
    def test_pnpm_v9_packages_and_snapshots(self):
        obs = parse("pnpm-lock.yaml", PNPM_V9)
        babel = self.one(obs, "@babel/core")
        self.assertEqual((babel.version, babel.exact, babel.kind, babel.ecosystem),
                         ("7.29.13", True, "lock", "npm"))
        self.assertEqual((babel.direct, babel.source_type, babel.public), (False, "registry", True))
        # deduped between packages: and snapshots:
        self.assertEqual(len([o for o in obs if o.name == "lodash"]), 1)
        self.assertEqual(self.one(obs, "lodash").version, "4.17.21")
        # peer suffix stripped
        rdom = self.one(obs, "react-dom")
        self.assertEqual(rdom.version, "18.3.1")
        # importer entries / specifiers are not parsed as packages
        self.assertNotIn("jest", self.names(obs))
        self.assertNotIn(".", self.names(obs))

    def test_pnpm_v6_slash_keys_and_peer_suffixes(self):
        obs = parse("pnpm-lock.yaml", PNPM_V6)
        scoped = self.one(obs, "@scope/name")
        self.assertEqual(scoped.version, "1.2.3")
        old = self.one(obs, "oldpkg")
        self.assertEqual(old.version, "0.1.0")
        # file: entries are not concrete registry versions
        self.assertNotIn("linkpkg", self.names(obs))

    def test_invalid_pnpm_raises_scan_error(self):
        self.scan_error(lambda: parse("pnpm-lock.yaml", "this is not a pnpm lockfile\n"), path="pnpm-lock.yaml")
        self.scan_error(lambda: parse("pnpm-lock.yaml", "foo: bar\n"), path="pnpm-lock.yaml")
        self.scan_error(lambda: parse("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"), path="pnpm-lock.yaml")

    def test_tabs_raise_scan_error(self):
        bad = "lockfileVersion: '9.0'\npackages:\n\tfoo@1.0.0:\n"
        self.scan_error(lambda: parse("pnpm-lock.yaml", bad), path="pnpm-lock.yaml")


# ====================================================================== pip
REQUIREMENTS_TXT = """# top level requirements
--index-url https://pypi.org/simple
-r other.txt
-e git+https://github.com/x/editable.git#egg=editdep
requests[socks]==2.31.0
flask>=2.0,<3.0  # trailing comment
numpy~=1.26
urllib3===2.0.7
six==1.16.*
django ; python_version >= "3.8"
somepkg (>=1.0)
click==8.1.7 \\
    --hash=sha256:deadbeef
name @ https://example.com/name-1.0.tar.gz
localpkg @ git+https://github.com/example/localpkg.git
git+https://github.com/example/mylib.git#egg=mylib
git+https://github.com/example/noegg.git
https://example.com/wheels/demo-1.0-py3-none-any.whl
./vendored/pkg
../relative/path
-f https://example.com/wheels
"""


class TestPipRequirements(PkgCase):
    def setUp(self):
        self.obs = parse("requirements.txt", REQUIREMENTS_TXT)

    def test_pin_with_extras_keeps_version(self):
        dep = self.one(self.obs, "requests")
        self.assertEqual(dep.version, "==2.31.0")
        self.assertTrue(dep.exact)
        self.assertEqual((dep.ecosystem, dep.kind, dep.direct, dep.source_type, dep.public),
                         ("pip", "manifest", True, "registry", True))
        self.assertEqual(dep.manifest, "requirements.txt")

    def test_range_and_compatible_release(self):
        flask = self.one(self.obs, "flask")
        self.assertEqual((flask.version, flask.exact), (">=2.0,<3.0", False))
        numpy = self.one(self.obs, "numpy")
        self.assertEqual((numpy.version, numpy.exact), ("~=1.26", False))

    def test_arbitrary_equality_is_exact_but_keeps_raw_text(self):
        dep = self.one(self.obs, "urllib3")
        self.assertEqual((dep.version, dep.exact), ("===2.0.7", True))

    def test_wildcard_equality_is_not_exact(self):
        dep = self.one(self.obs, "six")
        self.assertEqual((dep.version, dep.exact), ("==1.16.*", False))

    def test_marker_is_stripped(self):
        dep = self.one(self.obs, "django")
        self.assertEqual((dep.version, dep.exact), ("", False))

    def test_legacy_parenthesised_specifier(self):
        dep = self.one(self.obs, "somepkg")
        self.assertEqual(dep.version, ">=1.0")

    def test_line_continuation_with_hash(self):
        dep = self.one(self.obs, "click")
        self.assertEqual((dep.version, dep.exact), ("==8.1.7", True))

    def test_direct_url_reference(self):
        dep = self.one(self.obs, "name")
        self.assertEqual((dep.version, dep.source_type, dep.public, dep.exact), ("", "url", False, False))

    def test_pep508_name_at_git_url(self):
        dep = self.one(self.obs, "localpkg")
        self.assertEqual((dep.version, dep.source_type, dep.public), ("", "git", False))

    def test_git_url_with_egg(self):
        dep = self.one(self.obs, "mylib")
        self.assertEqual((dep.version, dep.source_type, dep.public, dep.direct), ("", "git", False, True))

    def test_git_url_without_egg_uses_last_segment(self):
        dep = self.one(self.obs, "noegg")
        self.assertEqual((dep.version, dep.source_type, dep.public), ("", "git", False))

    def test_whl_url_is_not_a_fake_https_dependency(self):
        self.assertNotIn("https", self.names(self.obs))
        self.assertNotIn("git+https", self.names(self.obs))
        self.assertNotIn("git", self.names(self.obs))
        self.assertNotIn("r", self.names(self.obs))
        self.assertNotIn("f", self.names(self.obs))
        self.assertNotIn("editdep", self.names(self.obs))
        self.assertNotIn("--index-url", self.names(self.obs))
        dep = self.one(self.obs, "demo-1.0-py3-none-any.whl")
        self.assertEqual((dep.source_type, dep.public, dep.version), ("url", False, ""))

    def test_path_lines_are_skipped(self):
        self.assertFalse(any(o.name.startswith(".") for o in self.obs))
        self.assertFalse(any(o.name == "vendored" for o in self.obs))

    def test_dash_requirements_variant(self):
        obs = parse("requirements-dev.txt", "pytest==8.0.0\n-r base.txt\n")
        dep = self.one(obs, "pytest")
        self.assertEqual((dep.version, dep.exact, dep.manifest), ("==8.0.0", True, "requirements-dev.txt"))
        self.assertEqual(len(obs), 1)


PYPROJECT_TOML = '''[build-system]
requires = ["setuptools>=61.0", "wheel"]

[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "requests[socks]>=2.20",
    "click>=8",
    "rich==13.7.0",
]

[project.optional-dependencies]
dev = ["pytest>=7,<9", "ruff"]
docs = ["sphinx>=7"]

[tool.poetry]
name = "demo"

[tool.poetry.dependencies]
python = "^3.11"
httpx = "^0.27"
pydantic = { version = "2.6.1", extras = ["email"] }
mygit = { git = "https://github.com/x/mygit.git", branch = "main" }
mylocal = { path = "../mylocal" }
myurl = { url = "https://example.com/myurl-1.0.tar.gz" }
requests = "^2.31"

[tool.poetry.dev-dependencies]
pytest = "^8.0"

[tool.poetry.group.lint.dependencies]
ruff = "0.4.0"
'''


class TestPipPyproject(PkgCase):
    def setUp(self):
        self.obs = parse("pyproject.toml", PYPROJECT_TOML)

    def test_pep621_extras_do_not_truncate_first_dependency(self):
        requests_obs = [o for o in self.obs if o.name == "requests" and o.kind == "manifest"]
        versions = sorted(o.version for o in requests_obs)
        self.assertEqual(versions, [">=2.20", "^2.31"])
        dep = self.one(self.obs, "requests", ">=2.20")
        self.assertEqual((dep.ecosystem, dep.direct, dep.exact, dep.source_type, dep.public),
                         ("pip", True, False, "registry", True))
        # regression: the second list item must still exist and not be swallowed
        click = self.one(self.obs, "click")
        self.assertEqual((click.version, click.exact), (">=8", False))
        self.assertNotIn("requests[socks]>=2.20", self.names(self.obs))
        self.assertNotIn('"click>=8"', self.names(self.obs))

    def test_project_exact_pin(self):
        dep = self.one(self.obs, "rich")
        self.assertEqual((dep.version, dep.exact), ("==13.7.0", True))

    def test_optional_dependency_groups(self):
        pytest_obs = [o for o in self.obs if o.name == "pytest"]
        self.assertEqual(sorted(o.version for o in pytest_obs), [">=7,<9", "^8.0"])
        self.assertTrue(all(o.direct for o in pytest_obs))
        ruff_obs = [o for o in self.obs if o.name == "ruff"]
        self.assertEqual(sorted(o.version for o in ruff_obs), ["", "0.4.0"])
        self.assertEqual(self.one(self.obs, "sphinx").version, ">=7")

    def test_build_system_requires_are_direct(self):
        dep = self.one(self.obs, "setuptools")
        self.assertEqual((dep.version, dep.direct, dep.source_type, dep.public), (">=61.0", True, "registry", True))
        self.assertEqual(self.one(self.obs, "wheel").version, "")

    def test_poetry_dependencies(self):
        self.assertNotIn("python", self.names(self.obs))
        httpx = self.one(self.obs, "httpx")
        self.assertEqual((httpx.version, httpx.exact, httpx.direct, httpx.source_type),
                         ("^0.27", False, True, "registry"))
        pydantic = self.one(self.obs, "pydantic")
        self.assertEqual((pydantic.version, pydantic.exact, pydantic.source_type), ("2.6.1", True, "registry"))
        gitdep = self.one(self.obs, "mygit")
        self.assertEqual((gitdep.source_type, gitdep.public), ("git", False))
        local = self.one(self.obs, "mylocal")
        self.assertEqual((local.source_type, local.public), ("path", False))
        url = self.one(self.obs, "myurl")
        self.assertEqual((url.source_type, url.public), ("url", False))

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("pyproject.toml", "[project\nname = 'x'\n"), path="pyproject.toml")

    def test_non_list_dependencies_raises_scan_error(self):
        self.scan_error(lambda: parse("pyproject.toml", '[project]\ndependencies = "x"\n'), path="pyproject.toml")


POETRY_LOCK = '''# This file is automatically @generated by Poetry 2.1 and should not be changed by hand.

[[package]]
name = "anyio"
version = "4.15.1"
description = "High level compatibility layer"
optional = false
python-versions = ">=3.9"
files = [
    {file = "anyio-4.15.1.tar.gz", hash = "sha256:x"},
]

[package.dependencies]
idna = ">=2.8"

[[package]]
name = "localpkg"
version = "0.1.0"
optional = false

[package.source]
type = "directory"
url = "../localpkg"

[[package]]
name = "forked"
version = "0.2.0"

[package.source]
type = "git"
url = "https://github.com/me/forked.git"
reference = "main"

[metadata]
lock-version = "2.1"
'''


class TestPipPoetryLock(PkgCase):
    def test_poetry_lock_entries(self):
        obs = parse("poetry.lock", POETRY_LOCK)
        anyio = self.one(obs, "anyio")
        self.assertEqual((anyio.version, anyio.exact, anyio.direct, anyio.kind, anyio.ecosystem),
                         ("4.15.1", True, False, "lock", "pip"))
        self.assertEqual((anyio.source_type, anyio.public), ("registry", True))
        local = self.one(obs, "localpkg")
        self.assertEqual((local.version, local.source_type, local.public, local.exact), ("0.1.0", "path", False, False))
        forked = self.one(obs, "forked")
        self.assertEqual((forked.version, forked.source_type, forked.public), ("0.2.0", "git", False))

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("poetry.lock", "[[package]\nname = 'x'\n"), path="poetry.lock")


PIPFILE = '''[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
requests = "*"
flask = ">=2.0"
click = "==8.1.7"
mygit = { git = "https://github.com/me/mygit.git", ref = "main" }
mylocal = { path = "../mylocal", editable = true }
requests-toolbelt = { version = ">=1.0" }

[dev-packages]
pytest = "*"
'''


class TestPipPipfile(PkgCase):
    def test_pipfile_packages(self):
        obs = parse("Pipfile", PIPFILE)
        requests = self.one(obs, "requests")
        self.assertEqual((requests.version, requests.exact, requests.direct, requests.kind, requests.ecosystem),
                         ("*", False, True, "manifest", "pip"))
        self.assertEqual((self.one(obs, "flask").version, self.one(obs, "flask").exact), (">=2.0", False))
        click = self.one(obs, "click")
        self.assertEqual((click.version, click.exact), ("==8.1.7", True))
        gitdep = self.one(obs, "mygit")
        self.assertEqual((gitdep.source_type, gitdep.public), ("git", False))
        local = self.one(obs, "mylocal")
        self.assertEqual((local.source_type, local.public), ("path", False))
        toolbelt = self.one(obs, "requests-toolbelt")
        self.assertEqual((toolbelt.version, toolbelt.source_type, toolbelt.exact), (">=1.0", "registry", False))
        self.assertEqual(self.one(obs, "pytest").version, "*")

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("Pipfile", "[packages\nrequests = '*'\n"), path="Pipfile")


PIPFILE_LOCK = """{
  "_meta": {"hash": {"sha256": "x"}},
  "default": {
    "requests": {"hashes": ["sha256:x"], "index": "pypi", "version": "==2.31.0"},
    "mylib": {"git": "https://github.com/me/mylib.git", "ref": "abc"},
    "localpkg": {"path": "./localpkg", "editable": true},
    "six": {"version": "==1.16.0"}
  },
  "develop": {
    "pytest": {"hashes": ["sha256:y"], "version": "==8.3.0"}
  }
}"""


class TestPipPipfileLock(PkgCase):
    def test_pipfile_lock_entries(self):
        obs = parse("Pipfile.lock", PIPFILE_LOCK)
        requests = self.one(obs, "requests")
        self.assertEqual((requests.version, requests.exact, requests.direct, requests.kind, requests.ecosystem),
                         ("2.31.0", True, False, "lock", "pip"))
        self.assertEqual((requests.source_type, requests.public), ("registry", True))
        self.assertEqual(self.one(obs, "six").version, "1.16.0")
        self.assertEqual(self.one(obs, "pytest").version, "8.3.0")
        mylib = self.one(obs, "mylib")
        self.assertEqual((mylib.version, mylib.source_type, mylib.public, mylib.exact), ("", "git", False, False))
        local = self.one(obs, "localpkg")
        self.assertEqual((local.version, local.source_type, local.public), ("", "path", False))
        self.assertNotIn("_meta", self.names(obs))

    def test_broken_json_raises_scan_error(self):
        self.scan_error(lambda: parse("Pipfile.lock", '{"default": {'), path="Pipfile.lock")


UV_LOCK = '''version = 1
requires-python = ">=3.9"
resolution-markers = [
    "python_full_version >= '3.10'",
    "python_full_version < '3.10'",
]

[[package]]
name = "asgiref"
version = "3.11.1"
source = { registry = "https://pypi.org/simple" }
resolution-markers = [
    "python_full_version < '3.10'",
]

[[package]]
name = "asgiref"
version = "3.12.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "myproj"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "forked"
version = "0.3.0"
source = { git = "https://github.com/me/forked.git?rev=main#abc" }
'''


class TestPipUvLock(PkgCase):
    def test_uv_lock_entries(self):
        obs = parse("uv.lock", UV_LOCK)
        versions = sorted(o.version for o in obs if o.name == "asgiref")
        self.assertEqual(versions, ["3.11.1", "3.12.1"])
        dep = self.one(obs, "asgiref", "3.11.1")
        self.assertEqual((dep.exact, dep.direct, dep.kind, dep.ecosystem, dep.source_type, dep.public),
                         (True, False, "lock", "pip", "registry", True))
        proj = self.one(obs, "myproj")
        self.assertEqual((proj.source_type, proj.public, proj.exact), ("path", False, False))
        forked = self.one(obs, "forked")
        self.assertEqual((forked.source_type, forked.public), ("git", False))

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("uv.lock", "[[package]\nname = 'x'\n"), path="uv.lock")


# ====================================================================== go
GO_MOD = '''module example.com/demo

go 1.21

require (
    github.com/pkg/errors v0.9.1
    golang.org/x/text v0.14.0 // indirect
    github.com/gin-gonic/gin v1.9.1
)

require github.com/stretchr/testify v1.8.4

replace github.com/pkg/errors => github.com/pkg/errors v0.9.1

replace (
    github.com/foo/bar => ../bar
    github.com/baz/qux v1.0.0 => github.com/baz/qux v1.0.1
)

exclude (
    github.com/bad/mod v1.2.3
)

retract (
    v1.0.0
)
'''


class TestGoMod(PkgCase):
    def setUp(self):
        self.obs = parse("go.mod", GO_MOD)

    def test_require_block_direct_and_indirect(self):
        errors = self.one(self.obs, "github.com/pkg/errors")
        self.assertEqual((errors.version, errors.direct, errors.exact, errors.kind, errors.ecosystem),
                         ("v0.9.1", True, True, "manifest", "go"))
        self.assertEqual((errors.source_type, errors.public, errors.manifest), ("registry", True, "go.mod"))
        text = self.one(self.obs, "golang.org/x/text")
        self.assertEqual((text.version, text.direct, text.exact), ("v0.14.0", False, True))
        gin = self.one(self.obs, "github.com/gin-gonic/gin")
        self.assertEqual((gin.version, gin.direct), ("v1.9.1", True))

    def test_single_line_require(self):
        testify = self.one(self.obs, "github.com/stretchr/testify")
        self.assertEqual((testify.version, testify.direct, testify.exact), ("v1.8.4", True, True))

    def test_replace_exclude_retract_are_ignored(self):
        for name in (
            "github.com/foo/bar", "github.com/baz/qux", "github.com/bad/mod",
            "example.com/demo", "go", "v1.0.0",
        ):
            with self.subTest(name=name):
                self.assertNotIn(name, self.names(self.obs))
        self.assertEqual(len(self.obs), 4)

    def test_unterminated_require_block_raises_scan_error(self):
        self.scan_error(lambda: parse("go.mod", "module x\nrequire (\n github.com/a/b v1.0.0\n"), path="go.mod")


# ====================================================================== cargo
CARGO_TOML = '''[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.38", features = [
    "rt",
    "macros",
] }
real-crate = { package = "real-crate", version = "2.0" }
alias-name = { package = "actual-crate", version = "0.5" }
localdep = { path = "../localdep" }
gitdep = { git = "https://github.com/example/gitdep.git" }
wsdep = { workspace = true }
pinned = "=3.4.5"

[dev-dependencies]
pretty_assertions = "1.4"

[build-dependencies]
cc = "1.0"

[workspace.dependencies]
serde_json = "1.0"

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[target.'cfg(windows)'.dev-dependencies]
winapi = "0.3"
'''

CARGO_TOML_SUBTABLE = '''[dependencies]
serde = "1.0"

[dependencies.tokio]
version = "1.38"
features = ["full"]
'''

CARGO_LOCK = '''# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "aho-corasick"
version = "1.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"
dependencies = [
 "memchr",
]

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "aho-corasick",
]

[[package]]
name = "forked"
version = "0.1.0"
source = "git+https://github.com/me/forked#deadbeef"
'''


class TestCargoToml(PkgCase):
    def setUp(self):
        self.obs = parse("Cargo.toml", CARGO_TOML)

    def test_string_and_inline_dependencies(self):
        serde = self.one(self.obs, "serde")
        self.assertEqual((serde.version, serde.exact, serde.direct, serde.kind, serde.ecosystem),
                         ("1.0", False, True, "manifest", "cargo"))
        self.assertEqual((serde.source_type, serde.public, serde.manifest), ("registry", True, "Cargo.toml"))
        tokio = self.one(self.obs, "tokio")
        self.assertEqual((tokio.version, tokio.exact, tokio.source_type), ("1.38", False, "registry"))

    def test_multiline_inline_table_produces_no_fake_version_dependency(self):
        self.assertNotIn("version", self.names(self.obs))
        self.assertNotIn("features", self.names(self.obs))
        self.assertNotIn("rt", self.names(self.obs))
        self.assertEqual([o.name for o in self.obs if o.name == "tokio"], ["tokio"])

    def test_package_rename_registers_real_crate_name(self):
        self.assertNotIn("alias-name", self.names(self.obs))
        real = self.one(self.obs, "actual-crate")
        self.assertEqual((real.version, real.source_type, real.public), ("0.5", "registry", True))
        same = self.one(self.obs, "real-crate")
        self.assertEqual(same.version, "2.0")

    def test_special_sources(self):
        local = self.one(self.obs, "localdep")
        self.assertEqual((local.source_type, local.public, local.exact), ("path", False, False))
        gitdep = self.one(self.obs, "gitdep")
        self.assertEqual((gitdep.source_type, gitdep.public), ("git", False))
        wsdep = self.one(self.obs, "wsdep")
        self.assertEqual((wsdep.source_type, wsdep.public, wsdep.version), ("workspace", False, ""))

    def test_exact_pin_with_equals(self):
        pinned = self.one(self.obs, "pinned")
        self.assertEqual((pinned.version, pinned.exact), ("=3.4.5", True))

    def test_dev_build_workspace_and_target_sections(self):
        self.assertEqual(self.one(self.obs, "pretty_assertions").version, "1.4")
        self.assertTrue(self.one(self.obs, "pretty_assertions").direct)
        self.assertEqual(self.one(self.obs, "cc").version, "1.0")
        self.assertEqual(self.one(self.obs, "serde_json").version, "1.0")
        self.assertEqual(self.one(self.obs, "libc").version, "0.2")
        self.assertEqual(self.one(self.obs, "winapi").version, "0.3")

    def test_dependency_subtable_form(self):
        obs = parse("Cargo.toml", CARGO_TOML_SUBTABLE)
        self.assertNotIn("version", self.names(obs))
        tokio = self.one(obs, "tokio")
        self.assertEqual(tokio.version, "1.38")
        self.assertEqual(self.one(obs, "serde").version, "1.0")

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("Cargo.toml", "[dependencies\nserde = '1.0'\n"), path="Cargo.toml")


class TestCargoLock(PkgCase):
    def test_cargo_lock_sources(self):
        obs = parse("Cargo.lock", CARGO_LOCK)
        aho = self.one(obs, "aho-corasick")
        self.assertEqual((aho.version, aho.exact, aho.direct, aho.kind, aho.ecosystem, aho.source_type, aho.public),
                         ("1.1.5", True, False, "lock", "cargo", "registry", True))
        workspace = self.one(obs, "demo")
        self.assertEqual((workspace.version, workspace.source_type, workspace.public, workspace.exact),
                         ("0.1.0", "path", False, False))
        forked = self.one(obs, "forked")
        self.assertEqual((forked.source_type, forked.public, forked.version), ("git", False, "0.1.0"))
        self.assertNotIn("memchr", self.names(obs))

    def test_broken_toml_raises_scan_error(self):
        self.scan_error(lambda: parse("Cargo.lock", "[[package]\nname = 'a'\n"), path="Cargo.lock")


# ====================================================================== composer
COMPOSER_JSON = """{
  "require": {
    "php": "^8.1",
    "php-64bit": ">=8.1",
    "ext-json": "*",
    "lib-pcre": "*",
    "composer": "^2.0",
    "composer-plugin-api": "^2.3",
    "composer-runtime-api": "^2.2",
    "monolog/monolog": "^3.0",
    "guzzlehttp/guzzle": "7.8.1",
    "symfony/console": "^6.4|^7.0",
    "vendor/branch": "dev-main",
    "vendor/url-dep": "https://example.com/pkg.tar.gz",
    "vendor/git-dep": "git@github.com:vendor/repo.git"
  },
  "require-dev": {
    "phpunit/phpunit": "^10.5"
  }
}
"""

COMPOSER_LOCK = """{
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0", "license": ["MIT"],
     "dist": {"type": "zip", "url": "https://api.github.com/x"}},
    {"name": "acme/multi", "version": "1.2.3", "license": ["MIT", "Apache-2.0"]},
    {"name": "acme/local", "version": "dev-main", "dist": {"type": "path", "url": "../local"}},
    {"name": "acme/branch", "version": "dev-feature", "dist": {"type": "zip"}}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "v10.5.20", "license": ["BSD-3-Clause"]}
  ]
}"""


class TestComposer(PkgCase):
    def test_platform_packages_are_excluded(self):
        obs = parse("composer.json", COMPOSER_JSON)
        for name in (
            "php", "php-64bit", "ext-json", "lib-pcre", "composer",
            "composer-plugin-api", "composer-runtime-api",
        ):
            with self.subTest(name=name):
                self.assertNotIn(name, self.names(obs))

    def test_composer_json_constraints(self):
        obs = parse("composer.json", COMPOSER_JSON)
        monolog = self.one(obs, "monolog/monolog")
        self.assertEqual((monolog.version, monolog.exact, monolog.direct, monolog.kind, monolog.ecosystem),
                         ("^3.0", False, True, "manifest", "composer"))
        self.assertEqual((monolog.source_type, monolog.public, monolog.manifest), ("registry", True, "composer.json"))
        guzzle = self.one(obs, "guzzlehttp/guzzle")
        self.assertEqual((guzzle.version, guzzle.exact), ("7.8.1", True))
        symfony = self.one(obs, "symfony/console")
        self.assertEqual((symfony.version, symfony.exact), ("^6.4|^7.0", False))
        self.assertEqual(self.one(obs, "phpunit/phpunit").version, "^10.5")

    def test_composer_branch_and_url_sources(self):
        obs = parse("composer.json", COMPOSER_JSON)
        branch = self.one(obs, "vendor/branch")
        self.assertEqual((branch.version, branch.source_type, branch.public, branch.exact), ("dev-main", "git", False, False))
        url = self.one(obs, "vendor/url-dep")
        self.assertEqual((url.source_type, url.public), ("url", False))
        git = self.one(obs, "vendor/git-dep")
        self.assertEqual((git.source_type, git.public), ("git", False))

    def test_broken_json_raises_scan_error(self):
        self.scan_error(lambda: parse("composer.json", '{"require": '), path="composer.json")

    def test_composer_lock(self):
        obs = parse("composer.lock", COMPOSER_LOCK)
        monolog = self.one(obs, "monolog/monolog")
        self.assertEqual((monolog.version, monolog.exact, monolog.direct, monolog.kind, monolog.ecosystem),
                         ("3.5.0", True, False, "lock", "composer"))
        self.assertEqual((monolog.license, monolog.source_type, monolog.public), ("MIT", "registry", True))
        multi = self.one(obs, "acme/multi")
        self.assertEqual(multi.license, "MIT/Apache-2.0")
        local = self.one(obs, "acme/local")
        self.assertEqual((local.source_type, local.public, local.exact, local.version), ("path", False, False, "dev-main"))
        branch = self.one(obs, "acme/branch")
        self.assertEqual((branch.source_type, branch.public, branch.exact), ("git", False, False))
        phpunit = self.one(obs, "phpunit/phpunit")
        self.assertEqual((phpunit.version, phpunit.exact, phpunit.license), ("v10.5.20", True, "BSD-3-Clause"))

    def test_broken_composer_lock_raises_scan_error(self):
        self.scan_error(lambda: parse("composer.lock", '{"packages": [}'), path="composer.lock")


# ====================================================================== gem
GEMFILE = '''source "https://rubygems.org"

gem "rails", "~> 7.0"
gem 'rack'
gem "puma", "6.4.2"
gem "nokogiri", "~> 1.15", ">= 1.15.4"
gem "sidekiq", require: false
gem "mygem", git: "https://github.com/me/mygem.git"
gem "ghgem", github: "me/ghgem"
gem "localgem", path: "../localgem"
gem "multi", ">= 1.0",
    "< 2.0"
# gem "commented", "1.0.0"

group :development, :test do
  gem "rspec", "~> 3.12"
  gem "factory_bot", "6.4.5" # inline comment
end
'''

GEMSPEC = '''Gem::Specification.new do |spec|
  spec.name = "demo"
  spec.add_dependency "rack", "~> 3.0"
  spec.add_runtime_dependency("nokogiri", [">= 1.13", "< 2.0"])
  spec.add_runtime_dependency 'json', '2.7.2'
  spec.add_development_dependency "rspec", "~> 3.12"
  spec.add_runtime_dependency "no_version"
end
'''

GEMFILE_LOCK = '''GIT
  remote: https://github.com/me/forked.git
  revision: abc123
  specs:
    forked (0.1.0)

PATH
  remote: ../localgem
  specs:
    localgem (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4)
      racc (~> 1.4)
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    racc (1.7.3)
    rails (7.0.8)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  forked!
  localgem!
  nokogiri (~> 1.15)
  rails (~> 7.0)

BUNDLED WITH
   2.4.19
'''


class TestGem(PkgCase):
    def test_gemfile_entries(self):
        obs = parse("Gemfile", GEMFILE)
        rails = self.one(obs, "rails")
        self.assertEqual((rails.version, rails.exact, rails.direct, rails.kind, rails.ecosystem),
                         ("~> 7.0", False, True, "manifest", "gem"))
        self.assertEqual((rails.source_type, rails.public, rails.manifest), ("registry", True, "Gemfile"))
        rack = self.one(obs, "rack")
        self.assertEqual((rack.version, rack.exact), ("", False))
        puma = self.one(obs, "puma")
        self.assertEqual((puma.version, puma.exact), ("6.4.2", True))
        nokogiri = self.one(obs, "nokogiri")
        self.assertEqual(nokogiri.version, "~> 1.15")
        self.assertEqual(self.one(obs, "sidekiq").version, "")
        self.assertEqual(self.one(obs, "multi").version, ">= 1.0")
        self.assertEqual(self.one(obs, "rspec").version, "~> 3.12")
        factory = self.one(obs, "factory_bot")
        self.assertEqual((factory.version, factory.exact), ("6.4.5", True))
        self.assertNotIn("commented", self.names(obs))

    def test_gemfile_sources(self):
        obs = parse("Gemfile", GEMFILE)
        mygem = self.one(obs, "mygem")
        self.assertEqual((mygem.source_type, mygem.public), ("git", False))
        self.assertEqual(self.one(obs, "ghgem").source_type, "git")
        local = self.one(obs, "localgem")
        self.assertEqual((local.source_type, local.public), ("path", False))

    def test_gemspec_dependencies(self):
        obs = parse("demo.gemspec", GEMSPEC)
        rack = self.one(obs, "rack")
        self.assertEqual((rack.version, rack.exact, rack.direct, rack.kind, rack.ecosystem),
                         ("~> 3.0", False, True, "manifest", "gem"))
        self.assertEqual(rack.manifest, "demo.gemspec")
        nokogiri = self.one(obs, "nokogiri")
        self.assertEqual((nokogiri.version, nokogiri.exact), ("", False))
        json_dep = self.one(obs, "json")
        self.assertEqual((json_dep.version, json_dep.exact), ("2.7.2", True))
        self.assertEqual(self.one(obs, "rspec").version, "~> 3.12")
        self.assertEqual(self.one(obs, "no_version").version, "")
        self.assertNotIn("demo", self.names(obs))

    def test_gemfile_lock(self):
        obs = parse("Gemfile.lock", GEMFILE_LOCK)
        nokogiri = self.one(obs, "nokogiri")
        self.assertEqual((nokogiri.version, nokogiri.exact, nokogiri.direct, nokogiri.kind, nokogiri.ecosystem),
                         ("1.15.4", True, True, "lock", "gem"))
        self.assertEqual((nokogiri.source_type, nokogiri.public), ("registry", True))
        racc = self.one(obs, "racc")
        self.assertEqual((racc.version, racc.exact, racc.direct), ("1.7.3", True, False))
        rails = self.one(obs, "rails")
        self.assertEqual((rails.version, rails.direct), ("7.0.8", True))
        forked = self.one(obs, "forked")
        self.assertEqual((forked.version, forked.source_type, forked.public, forked.direct),
                         ("0.1.0", "git", False, True))
        local = self.one(obs, "localgem")
        self.assertEqual((local.version, local.source_type, local.public, local.exact, local.direct),
                         ("0.1.0", "path", False, False, True))
        for name in ("ruby", "BUNDLED WITH", "PLATFORMS", "2.4.19", "GEM", "DEPENDENCIES"):
            self.assertNotIn(name, self.names(obs))
        # platform duplicates collapse to one observation
        self.assertEqual(len([o for o in obs if o.name == "nokogiri"]), 1)
        self.assertEqual(len(obs), 5)


# ====================================================================== parse_requirements_tree
class TestRequirementsTree(PkgCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        full = os.path.join(self.root, rel)
        parent = os.path.dirname(full)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)
        return full

    def tree(self, display="requirements.txt", **kwargs):
        return packages.parse_requirements_tree(self.root, display, **kwargs)

    def test_two_level_include(self):
        self.write("requirements.txt", "requests==2.31.0\n-r base.txt\n")
        self.write("base.txt", "click>=8.0\n-r sub/extra.txt\n")
        self.write("sub/extra.txt", "rich==13.7.0\n")
        obs = self.tree()
        requests = self.one(obs, "requests")
        self.assertEqual((requests.manifest, requests.kind), ("requirements.txt", "manifest"))
        click = self.one(obs, "click")
        self.assertEqual(click.manifest, "base.txt")
        self.assertEqual((click.version, click.exact), (">=8.0", False))
        rich = self.one(obs, "rich")
        self.assertEqual((rich.manifest, rich.version, rich.exact), ("sub/extra.txt", "==13.7.0", True))
        self.assertEqual(len(obs), 3)

    def test_depth_limit_allowed_and_exceeded(self):
        self.write("requirements.txt", "-r a.txt\n")
        self.write("a.txt", "-r b.txt\n")
        self.write("b.txt", "-r c.txt\n")
        self.write("c.txt", "deep==1.0.0\n")
        obs = self.tree()
        self.assertEqual(self.one(obs, "deep").manifest, "c.txt")
        # one more level exceeds max_include_depth=3
        self.write("c.txt", "-r d.txt\n")
        self.write("d.txt", "deeper==1.0.0\n")
        err = self.scan_error(self.tree, code="include_depth", path="d.txt")
        self.assertIn("max_include_depth", err.message)

    def test_custom_max_include_depth(self):
        self.write("requirements.txt", "-r a.txt\n")
        self.write("a.txt", "-r b.txt\n")
        self.write("b.txt", "b==1.0.0\n")
        obs = self.tree(max_include_depth=2)
        self.assertEqual(self.one(obs, "b").manifest, "b.txt")
        self.scan_error(lambda: self.tree(max_include_depth=1), code="include_depth", path="b.txt")

    def test_long_requirement_forms(self):
        self.write("requirements.txt", "--requirement base.txt\n--requirement=other.txt\n")
        self.write("base.txt", "a==1.0.0\n")
        self.write("other.txt", "b==2.0.0\n")
        obs = self.tree()
        self.assertEqual(sorted(o.name for o in obs), ["a", "b"])

    def test_duplicate_include_parsed_once(self):
        self.write("requirements.txt", "-r base.txt\n-r base.txt\n-r other.txt\n")
        self.write("base.txt", "shared==1.0.0\n-r other.txt\n")
        self.write("other.txt", "shared2==2.0.0\n")
        obs = self.tree()
        self.assertEqual(sorted(o.name for o in obs), ["shared", "shared2"])
        self.assertEqual(len(obs), 2)

    def test_cycles_terminate(self):
        self.write("requirements.txt", "rootpkg==1.0.0\n-r a.txt\n")
        self.write("a.txt", "apkg==1.0.0\n-r requirements.txt\n-r b.txt\n")
        self.write("b.txt", "bpkg==1.0.0\n-r a.txt\n")
        obs = self.tree()
        self.assertEqual(sorted(o.name for o in obs), ["apkg", "bpkg", "rootpkg"])
        self.assertEqual(len(obs), 3)

    def test_escape_dotdot_raises_unsupported_include(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        with open(os.path.join(outside.name, "secret.txt"), "w", encoding="utf-8") as fh:
            fh.write("secret==1.0.0\n")
        self.write("reqs/requirements.txt", "-r ../../secret.txt\n")
        self.scan_error(
            lambda: self.tree("reqs/requirements.txt"),
            code="unsupported_include", path="../../secret.txt",
        )

    def test_absolute_include_raises_unsupported_include(self):
        target = self.write("base.txt", "a==1.0.0\n")
        self.write("requirements.txt", f"-r {target}\n")
        self.scan_error(self.tree, code="unsupported_include", path=target)

    def test_url_include_raises_unsupported_include(self):
        self.write("requirements.txt", "-r https://example.com/requirements.txt\n")
        self.scan_error(
            self.tree, code="unsupported_include",
            path="https://example.com/requirements.txt",
        )
        self.write("requirements.txt", "--requirement=http://example.com/req.txt\n")
        self.scan_error(self.tree, code="unsupported_include")

    def test_missing_include_raises_parse_error(self):
        self.write("requirements.txt", "requests==2.31.0\n-r missing.txt\n")
        self.scan_error(self.tree, code="parse_error", path="missing.txt")

    def test_missing_root_raises_parse_error(self):
        self.scan_error(lambda: self.tree("nope.txt"), code="parse_error", path="nope.txt")

    def test_symlink_escape_raises_unsupported_include(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        outside_file = os.path.join(outside.name, "evil.txt")
        with open(outside_file, "w", encoding="utf-8") as fh:
            fh.write("evil==1.0.0\n")
        os.symlink(outside_file, os.path.join(self.root, "linked.txt"))
        self.write("requirements.txt", "-r linked.txt\n")
        self.scan_error(self.tree, code="unsupported_include", path="linked.txt")

    def test_relative_include_resolves_next_to_including_file(self):
        self.write("sub/requirements.txt", "-r base.txt\n")
        self.write("sub/base.txt", "subdep==1.0.0\n")
        obs = self.tree("sub/requirements.txt")
        dep = self.one(obs, "subdep")
        self.assertEqual(dep.manifest, "sub/base.txt")
        self.assertEqual(len(obs), 1)

    def test_non_include_options_and_editables_are_ignored(self):
        self.write(
            "requirements.txt",
            "--index-url https://pypi.org/simple\n-e git+https://github.com/x/e.git#egg=editdep\n"
            "-c constraints.txt\nclick==8.1.7\n",
        )
        obs = self.tree()
        self.assertEqual(self.names(obs), ["click"])

    def test_tree_starting_file_escape_rejected(self):
        self.scan_error(lambda: self.tree("../outside.txt"), code="unsupported_include")


# ====================================================================== merge_observations
class TestMergeObservations(PkgCase):
    def test_empty(self):
        self.assertEqual(packages.merge_observations([]), [])

    def test_single_exact_observation(self):
        deps = packages.merge_observations([
            make_obs("npm", "lodash", "4.17.21", "package-lock.json", exact=True, direct=False, kind="lock"),
        ])
        self.assertEqual(len(deps), 1)
        dep = deps[0]
        self.assertEqual((dep.ecosystem, dep.name, dep.version, dep.manifest), ("npm", "lodash", "4.17.21", "package-lock.json"))
        self.assertEqual((dep.exact_version, dep.resolved, dep.direct, dep.source_type, dep.public),
                         ("4.17.21", ["4.17.21"], False, "registry", True))

    def test_manifest_range_plus_lock_pin_prefers_lock(self):
        deps = packages.merge_observations([
            make_obs("npm", "lodash", "^4.17.0", "package.json", direct=True, exact=False, kind="manifest"),
            make_obs("npm", "lodash", "4.17.21", "package-lock.json", direct=False, exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertEqual((dep.exact_version, dep.version, dep.manifest), ("4.17.21", "4.17.21", "package-lock.json"))
        self.assertEqual(dep.resolved, ["4.17.21"])
        self.assertTrue(dep.direct)
        self.assertEqual(len(dep.observations), 2)

    def test_multi_version_lock_sets_exact_version_none(self):
        deps = packages.merge_observations([
            make_obs("npm", "debug", "4.3.4", "package-lock.json", direct=False, exact=True, kind="lock"),
            make_obs("npm", "debug", "2.6.9", "package-lock.json", direct=False, exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertIsNone(dep.exact_version)
        self.assertEqual(dep.resolved, ["2.6.9", "4.3.4"])
        self.assertEqual((dep.version, dep.manifest), ("2.6.9", "package-lock.json"))

    def test_lock_multi_version_with_manifest_range_uses_manifest_version(self):
        deps = packages.merge_observations([
            make_obs("pip", "asgiref", ">=3.0", "pyproject.toml", direct=True, exact=False, kind="manifest"),
            make_obs("pip", "asgiref", "3.11.1", "uv.lock", direct=False, exact=True, kind="lock"),
            make_obs("pip", "asgiref", "3.12.1", "uv.lock", direct=False, exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertIsNone(dep.exact_version)
        self.assertEqual(dep.resolved, ["3.11.1", "3.12.1"])
        self.assertEqual((dep.version, dep.manifest), (">=3.0", "pyproject.toml"))

    def test_same_exact_version_from_manifest_and_lock(self):
        deps = packages.merge_observations([
            make_obs("npm", "left-pad", "1.3.0", "package.json", direct=True, exact=True, kind="manifest"),
            make_obs("npm", "left-pad", "1.3.0", "package-lock.json", direct=False, exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertEqual((dep.exact_version, dep.version, dep.manifest), ("1.3.0", "1.3.0", "package.json"))
        self.assertEqual(dep.resolved, ["1.3.0"])

    def test_exact_versions_ignore_empty_strings(self):
        deps = packages.merge_observations([
            make_obs("pip", "pkg", "", "Pipfile.lock", exact=True, kind="lock"),
            make_obs("pip", "pkg", "1.0.0", "poetry.lock", exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertEqual((dep.exact_version, dep.resolved), ("1.0.0", ["1.0.0"]))

    def test_pip_pep503_normalisation_merges(self):
        deps = packages.merge_observations([
            make_obs("pip", "Foo_Bar", ">=1.0", "requirements.txt", direct=True, exact=False),
            make_obs("pip", "foo-bar", "1.0.0", "poetry.lock", direct=False, exact=True, kind="lock"),
        ])
        self.assertEqual(len(deps), 1)
        dep = deps[0]
        self.assertEqual(dep.name, "foo-bar")
        self.assertTrue(dep.direct)
        self.assertEqual(dep.exact_version, "1.0.0")
        self.assertEqual(dep.manifest, "poetry.lock")
        self.assertEqual(sorted(o["name"] for o in dep.observations), ["Foo_Bar", "foo-bar"])

    def test_npm_and_composer_names_lowercased(self):
        deps = packages.merge_observations([
            make_obs("npm", "Lodash", "^4.17.0", "package.json"),
            make_obs("npm", "lodash", "4.17.21", "package-lock.json", exact=True, kind="lock", direct=False),
            make_obs("composer", "Monolog/Monolog", "^3.0", "composer.json"),
            make_obs("composer", "monolog/monolog", "3.5.0", "composer.lock", exact=True, kind="lock", direct=False),
        ])
        names = [(d.ecosystem, d.name) for d in deps]
        self.assertEqual(names, [("composer", "monolog/monolog"), ("npm", "lodash")])
        self.assertEqual(deps[0].exact_version, "3.5.0")
        self.assertEqual(deps[1].exact_version, "4.17.21")

    def test_go_cargo_gem_names_are_not_normalised(self):
        deps = packages.merge_observations([
            make_obs("go", "github.com/Foo/Bar", "v1.0.0", "go.mod", exact=True),
            make_obs("cargo", "Foo_Bar", "1.0", "Cargo.toml"),
            make_obs("gem", "Foo_Bar", "1.2.3", "Gemfile"),
        ])
        names = [(d.ecosystem, d.name) for d in deps]
        self.assertEqual(names, [("cargo", "Foo_Bar"), ("gem", "Foo_Bar"), ("go", "github.com/Foo/Bar")])

    def test_direct_promotion(self):
        deps = packages.merge_observations([
            make_obs("npm", "a", "1.0.0", "package-lock.json", direct=False, exact=True, kind="lock"),
            make_obs("npm", "a", "^1.0.0", "package.json", direct=True, kind="manifest"),
            make_obs("npm", "b", "2.0.0", "package-lock.json", direct=False, exact=True, kind="lock"),
        ])
        by_name = {d.name: d for d in deps}
        self.assertTrue(by_name["a"].direct)
        self.assertFalse(by_name["b"].direct)

    def test_source_type_and_public(self):
        deps = packages.merge_observations([
            make_obs("npm", "a", "^1.0", "package.json", source_type="registry", public=True),
            make_obs("npm", "a", "1.0.0", "package-lock.json", exact=True, kind="lock", direct=False,
                     source_type="git", public=False),
            make_obs("npm", "b", "2.0.0", "package-lock.json", exact=True, kind="lock", direct=False,
                     source_type="path", public=False),
            make_obs("npm", "c", "3.0.0", "package-lock.json", exact=True, kind="lock", direct=False),
            make_obs("npm", "c", "^3.0", "package.json", kind="manifest", direct=False),
            make_obs("npm", "d", "4.0.0", "package-lock.json", exact=True, kind="lock", direct=False,
                     source_type="url", public=False),
            make_obs("npm", "d", "4.0.0", "yarn.lock", exact=True, kind="lock", direct=False,
                     source_type="path", public=False),
            make_obs("npm", "e", "5.0.0", "package-lock.json", exact=True, kind="lock", direct=False,
                     source_type="workspace", public=False),
            make_obs("npm", "f", "6.0.0", "package-lock.json", exact=True, kind="lock", direct=False,
                     source_type="unknown", public=False),
        ])
        by_name = {d.name: d for d in deps}
        self.assertEqual((by_name["a"].source_type, by_name["a"].public), ("git", False))
        self.assertEqual((by_name["b"].source_type, by_name["b"].public), ("path", False))
        self.assertEqual(by_name["c"].source_type, "registry")
        self.assertTrue(by_name["c"].public)
        # sorted first among the non-registry source types present
        self.assertEqual((by_name["d"].source_type, by_name["d"].public), ("path", False))
        self.assertEqual(by_name["e"].source_type, "workspace")
        self.assertEqual(by_name["f"].source_type, "unknown")

    def test_license_merge(self):
        deps = packages.merge_observations([
            make_obs("npm", "a", "1.0.0", "package-lock.json", exact=True, kind="lock", license="MIT"),
            make_obs("npm", "a", "1.0.0", "extra.json", exact=False, license="Apache-2.0", source_type="git"),
            make_obs("npm", "b", "2.0.0", "package-lock.json", exact=True, kind="lock", license=""),
        ])
        by_name = {d.name: d for d in deps}
        self.assertEqual(by_name["a"].license, "Apache-2.0")
        self.assertEqual(by_name["b"].license, "")

    def test_observations_sorted_and_serialised(self):
        deps = packages.merge_observations([
            make_obs("npm", "a", "^1.0", "package.json", kind="manifest"),
            make_obs("npm", "a", "1.0.0", "package-lock.json", exact=True, direct=False, kind="lock"),
            make_obs("npm", "a", "1.0.1", "yarn.lock", exact=True, direct=False, kind="lock"),
        ])
        obs = deps[0].observations
        self.assertTrue(all(isinstance(o, dict) for o in obs))
        keys = [(o["kind"], o["manifest"], o["version"], o["name"]) for o in obs]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(keys, [
            ("lock", "package-lock.json", "1.0.0", "a"),
            ("lock", "yarn.lock", "1.0.1", "a"),
            ("manifest", "package.json", "^1.0", "a"),
        ])
        self.assertEqual(obs[0], make_obs("npm", "a", "1.0.0", "package-lock.json", exact=True, direct=False, kind="lock").as_dict())

    def test_dependencies_sorted_by_ecosystem_and_name(self):
        deps = packages.merge_observations([
            make_obs("pip", "requests", "2.31.0", "requirements.txt", exact=True),
            make_obs("npm", "zeta", "1.0.0", "package.json"),
            make_obs("npm", "alpha", "1.0.0", "package.json"),
            make_obs("composer", "vendor/pkg", "1.0.0", "composer.lock", exact=True, kind="lock"),
            make_obs("go", "example.com/mod", "v1.0.0", "go.mod", exact=True),
            make_obs("cargo", "serde", "1.0", "Cargo.toml"),
            make_obs("gem", "rails", "7.0.8", "Gemfile.lock", exact=True, kind="lock"),
        ])
        self.assertEqual(
            [(d.ecosystem, d.name) for d in deps],
            [
                ("cargo", "serde"),
                ("composer", "vendor/pkg"),
                ("gem", "rails"),
                ("go", "example.com/mod"),
                ("npm", "alpha"),
                ("npm", "zeta"),
                ("pip", "requests"),
            ],
        )

    def test_as_dict_shape(self):
        deps = packages.merge_observations([
            make_obs("npm", "a", "1.0.0", "package-lock.json", exact=True, kind="lock", license="MIT"),
        ])
        doc = deps[0].as_dict()
        self.assertEqual(
            set(doc.keys()),
            {"name", "ecosystem", "manifest", "version", "direct", "exact_version", "resolved",
             "license", "public", "source_type", "observations"},
        )
        self.assertEqual(doc["exact_version"], "1.0.0")
        self.assertEqual(doc["resolved"], ["1.0.0"])
        self.assertEqual(doc["license"], "MIT")
        self.assertEqual(len(doc["observations"]), 1)

    def test_non_observation_rejected(self):
        with self.assertRaises(TypeError):
            packages.merge_observations([{"name": "a"}])

    def test_end_to_end_parse_then_merge(self):
        observations = parse("package.json", PACKAGE_JSON) + parse("package-lock.json", PACKAGE_LOCK_V3)
        deps = packages.merge_observations(observations)
        by_name = {(d.ecosystem, d.name): d for d in deps}
        lodash = by_name[("npm", "lodash")]
        self.assertEqual(lodash.exact_version, "4.17.21")
        # package.json pins the same exact version, so the manifest wins as provider
        self.assertEqual(lodash.manifest, "package.json")
        self.assertTrue(lodash.direct)
        self.assertEqual(lodash.license, "MIT")
        self.assertEqual(lodash.source_type, "registry")
        mylib = by_name[("npm", "mylib")]
        self.assertEqual((mylib.source_type, mylib.public), ("path", False))
        gitdep = by_name[("npm", "gitdep")]
        self.assertEqual((gitdep.source_type, gitdep.public, gitdep.exact_version), ("git", False, "1.0.0"))
        # manifest-only range stays a range
        react = by_name[("npm", "react")]
        self.assertIsNone(react.exact_version)
        self.assertEqual((react.version, react.manifest, react.resolved), ("^18.2.0", "package.json", []))


# ====================================================================== all 20 file kinds
ALL_KIND_FIXTURES = {
    "package.json": (("npm", "manifest"), '{"dependencies": {"a": "1.0.0"}}'),
    "package-lock.json": (("npm", "lock"), '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}}'),
    "npm-shrinkwrap.json": (("npm", "lock"), '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}}'),
    "yarn.lock": (("npm", "lock"), 'a@^1.0.0:\n  version "1.0.0"\n'),
    "pnpm-lock.yaml": (("npm", "lock"), "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: x}\n"),
    "requirements.txt": (("pip", "manifest"), "a==1.0.0\n"),
    "requirements-dev.txt": (("pip", "manifest"), "a==1.0.0\n"),
    "pyproject.toml": (("pip", "manifest"), '[project]\ndependencies = ["a==1.0.0"]\n'),
    "Pipfile": (("pip", "manifest"), '[packages]\na = "==1.0.0"\n'),
    "poetry.lock": (("pip", "lock"), '[[package]]\nname = "a"\nversion = "1.0.0"\n'),
    "Pipfile.lock": (("pip", "lock"), '{"default": {"a": {"version": "==1.0.0"}}}'),
    "uv.lock": (("pip", "lock"), '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'),
    "go.mod": (("go", "manifest"), "module example.com/m\n\nrequire example.com/a v1.0.0\n"),
    "Cargo.toml": (("cargo", "manifest"), '[dependencies]\na = "1.0"\n'),
    "Cargo.lock": (("cargo", "lock"), '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'),
    "composer.json": (("composer", "manifest"), '{"require": {"vendor/a": "^1.0"}}'),
    "composer.lock": (("composer", "lock"), '{"packages": [{"name": "vendor/a", "version": "1.0.0"}]}'),
    "Gemfile": (("gem", "manifest"), 'gem "a", "~> 1.0"\n'),
    "demo.gemspec": (("gem", "manifest"), 'spec.add_dependency "a", "~> 1.0"\n'),
    "Gemfile.lock": (("gem", "lock"), "GEM\n  specs:\n    a (1.0.0)\n\nDEPENDENCIES\n  a\n"),
}


class TestAllFileKinds(PkgCase):
    def test_all_twenty_file_kinds_parse(self):
        self.assertGreaterEqual(len(ALL_KIND_FIXTURES), 18)
        for name, ((ecosystem, kind), text) in ALL_KIND_FIXTURES.items():
            with self.subTest(name=name):
                self.assertEqual(packages.manifest_kind(name), (ecosystem, kind))
                obs = parse("proj/" + name, text)
                self.assertGreaterEqual(len(obs), 1)
                for o in obs:
                    self.assertEqual(o.ecosystem, ecosystem)
                    self.assertEqual(o.kind, kind)
                    self.assertEqual(o.manifest, "proj/" + name)
                self.assertTrue(any(o.kind == kind for o in obs))

    def test_truncated_utf8_raises_scan_error(self):
        self.scan_error(lambda: parse("package.json", b'{"dependencies": {"a": "\xff"}}'), path="package.json")
        self.scan_error(lambda: parse("go.mod", b"require example.com/a v1.0.0 \xff\n"), path="go.mod")

    def test_utf8_bom_is_tolerated(self):
        obs = parse("requirements.txt", b"\xef\xbb\xbfrequests==2.31.0\n")
        self.assertEqual(self.one(obs, "requests").version, "==2.31.0")


class TestM2RepairRegressions(PkgCase):
    """Regression tests for Ergo M2 findings V-02/V-04/V-05/V-06/V-07."""

    # ---- V-02 pnpm fail-closed ----
    def test_pnpm_broken_entry_mixed_with_good_raises(self):
        text = (
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  good@1.0.0:\n"
            "    resolution: {integrity: x}\n"
            "  garbage\n"
        )
        self.scan_error(lambda: parse("pnpm-lock.yaml", text), path="pnpm-lock.yaml")

    def test_pnpm_only_broken_entry_raises(self):
        text = "lockfileVersion: '9.0'\npackages:\n  garbage\n"
        self.scan_error(lambda: parse("pnpm-lock.yaml", text), path="pnpm-lock.yaml")

    def test_pnpm_bad_version_raises(self):
        text = (
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  good@1.0.0:\n"
            "    resolution: {integrity: x}\n"
            "  bad@not-a-version:\n"
            "    resolution: {integrity: y}\n"
        )
        self.scan_error(lambda: parse("pnpm-lock.yaml", text), path="pnpm-lock.yaml")

    def test_pnpm_snapshots_broken_entry_raises(self):
        text = (
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  good@1.0.0:\n"
            "    resolution: {integrity: x}\n"
            "snapshots:\n"
            "  garbage\n"
        )
        self.scan_error(lambda: parse("pnpm-lock.yaml", text), path="pnpm-lock.yaml")

    def test_pnpm_non_two_space_indent_still_parses(self):
        text = (
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "    dur@1.2.3:\n"
            "        resolution: {integrity: x}\n"
        )
        obs = parse("pnpm-lock.yaml", text)
        dep = self.one(obs, "dur")
        self.assertEqual((dep.version, dep.exact), ("1.2.3", True))

    # ---- V-04 requirements tree NUL path ----
    def test_requirements_nul_include_is_scan_error(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "requirements.txt"), "w", encoding="utf-8") as fh:
                fh.write("-r bad\x00name\n")
            with self.assertRaises(core.ScanError) as cm:
                packages.parse_requirements_tree(root, "requirements.txt")
            self.assertEqual(cm.exception.code, "unsupported_include")
            self.assertEqual(cm.exception.exit_code, core.ExitCode.SCAN_OR_COVERAGE)
            with self.assertRaises(core.ScanError) as cm2:
                packages.parse_requirements_tree(root, "bad\x00req.txt")
            self.assertEqual(cm2.exception.code, "unsupported_include")

    # ---- V-05 exact version normalisation ----
    def test_pip_double_equals_and_lock_plain_merge_as_exact(self):
        deps = packages.merge_observations([
            make_obs("pip", "requests", "==1.2.3", "requirements.txt",
                     direct=True, exact=True, kind="manifest"),
            make_obs("pip", "requests", "1.2.3", "poetry.lock",
                     direct=False, exact=True, kind="lock"),
        ])
        self.assertEqual(len(deps), 1)
        dep = deps[0]
        self.assertEqual(dep.exact_version, "1.2.3")
        self.assertEqual(dep.resolved, ["1.2.3"])
        self.assertEqual(dep.version, "1.2.3")
        self.assertEqual(dep.manifest, "requirements.txt")
        raw_versions = sorted(o["version"] for o in dep.observations)
        self.assertEqual(raw_versions, ["1.2.3", "==1.2.3"])

    def test_cargo_single_equals_and_lock_plain_merge_as_exact(self):
        deps = packages.merge_observations([
            make_obs("cargo", "serde", "=1.2.3", "Cargo.toml",
                     direct=True, exact=True, kind="manifest"),
            make_obs("cargo", "serde", "1.2.3", "Cargo.lock",
                     direct=False, exact=True, kind="lock"),
        ])
        self.assertEqual(len(deps), 1)
        dep = deps[0]
        self.assertEqual(dep.exact_version, "1.2.3")
        self.assertEqual(dep.resolved, ["1.2.3"])
        self.assertEqual(dep.version, "1.2.3")
        raw_versions = sorted(o["version"] for o in dep.observations)
        self.assertEqual(raw_versions, ["1.2.3", "=1.2.3"])

    def test_exact_normalisation_still_detects_multiple_versions(self):
        deps = packages.merge_observations([
            make_obs("pip", "pkg", "==1.2.3", "requirements.txt", exact=True),
            make_obs("pip", "pkg", "1.2.3", "poetry.lock", exact=True, kind="lock"),
            make_obs("pip", "pkg", "2.0.0", "poetry.lock", exact=True, kind="lock"),
        ])
        dep = deps[0]
        self.assertIsNone(dep.exact_version)
        self.assertEqual(dep.resolved, ["1.2.3", "2.0.0"])

    # ---- V-06 yarn damaged block ----
    def test_yarn_damaged_block_after_good_block_raises(self):
        text = (
            "good@^1.0.0:\n"
            '  version "1.0.0"\n'
            "\n"
            "broken@^2.0.0:\n"
            "  this is not a version line\n"
        )
        self.scan_error(lambda: parse("yarn.lock", text), path="yarn.lock")

    def test_yarn_damaged_block_with_only_resolved_raises(self):
        text = (
            "good@^1.0.0:\n"
            '  version "1.0.0"\n'
            "broken@^2.0.0:\n"
            '  resolved "https://example.com/broken.tgz"\n'
        )
        self.scan_error(lambda: parse("yarn.lock", text), path="yarn.lock")

    # ---- V-07 go indirect marker ----
    def test_go_comment_substring_is_not_indirect(self):
        text = (
            "module example.com/m\n"
            "\n"
            "require (\n"
            "    example.com/a v1.0.0 // notindirect\n"
            "    example.com/b v1.0.0 // indirect\n"
            "    example.com/c v1.0.0 // indirect-ish\n"
            "    example.com/d v1.0.0 // indirect\n"
            ")\n"
        )
        obs = parse("go.mod", text)
        a = self.one(obs, "example.com/a")
        b = self.one(obs, "example.com/b")
        c = self.one(obs, "example.com/c")
        self.assertTrue(a.direct)
        self.assertFalse(b.direct)
        self.assertTrue(c.direct)
        self.assertEqual(len(obs), 4)


if __name__ == "__main__":
    unittest.main()
