"""Detect Cargo configurations that silently disable post-quantum key exchange.

Background: rustls only offers the hybrid X25519MLKEM768 group through its
aws-lc-rs provider. iroh's default features include `tls-ring`, and its
`Minimal`/`N0` presets install ring whenever `tls-ring` is enabled, even when
`tls-aws-lc-rs` is enabled too. Cargo features are additive, so a crate that
asks for `tls-aws-lc-rs` without disabling iroh's defaults still ends up on
ring, which has no ML-KEM. Nothing warns about this.

Static checks read manifests. If `cargo` is available, `--resolve` confirms
the feature set Cargo actually resolved for each package.
"""
import fnmatch
import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib

SKIP_DIRS = {"target", ".git", "node_modules", ".venv"}
DEP_TABLES = ("dependencies", "build-dependencies")
IROH_DEFAULT_TLS = "tls-ring"
IROH_PQ_TLS = "tls-aws-lc-rs"
RUSTLS_AWS = {"aws_lc_rs", "aws-lc-rs"}
RUSTLS_PREFER_PQ = "prefer-post-quantum"

FIX_IROH = """\
iroh = { version = "1", default-features = false, features = ["tls-aws-lc-rs"] }  # re-add other defaults you need
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }

let mut p = rustls::crypto::aws_lc_rs::default_provider();
p.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];  // hybrid first, classical fallback
let ep = Endpoint::builder(preset).crypto_provider(Arc::new(p)).bind().await?;"""

FIX_RUSTLS = 'rustls = { ..., features = ["aws_lc_rs", "prefer-post-quantum"] }'

FIX_PROVIDER = "Set the provider explicitly (`.crypto_provider(...)` / `builder_with_provider(...)`) " \
               "and check the negotiated key-exchange group at handshake time."


@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | info
    manifest: str
    message: str
    fix: str
    line: int = None  # 1-based line of the dependency entry in the manifest, when known


@dataclass
class DepSpec:
    default_features: bool
    features: set


class ManifestError(ValueError):
    """A Cargo.toml that cannot be read or is not valid TOML."""


def _load(path: Path) -> dict:
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ManifestError(f"{type(e).__name__}: {e}") from e


# Manifests are user input: a value of the wrong type is skipped (Cargo itself would reject
# the manifest) instead of stopping the whole audit.
def _table(value) -> dict:
    return value if isinstance(value, dict) else {}


def _strs(value) -> list:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _spec(raw, workspace_deps: dict, name: str) -> DepSpec:
    if not isinstance(raw, dict):
        return DepSpec(True, set())          # "1.0" (or a malformed entry): default features on
    features = set(_strs(raw.get("features")))
    if raw.get("workspace"):
        base = _spec(workspace_deps.get(name, "*"), {}, name)
        # A member cannot re-disable defaults the workspace left on.
        return DepSpec(base.default_features or "default" in features, base.features | features)
    default = raw.get("default-features", raw.get("default_features", True))
    # Listing the "default" feature switches the defaults back on, whatever default-features says.
    return DepSpec(bool(default) or "default" in features, features)


def _deps(manifest: dict, workspace_deps: dict = None):
    """Yield (package name, raw spec, dependency key) for every normal and build dependency entry,
    including target-specific ones. The key differs from the package name for renamed dependencies;
    a `workspace = true` entry takes the package name from the workspace's entry for that key."""
    workspace_deps = workspace_deps or {}
    tables = [_table(manifest.get(t)) for t in DEP_TABLES]
    for target in _table(manifest.get("target")).values():
        tables += [_table(_table(target).get(t)) for t in DEP_TABLES]
    for table in tables:
        for key, raw in table.items():
            if not isinstance(raw, (str, dict)):
                continue
            name = key
            if isinstance(raw, dict):
                source = workspace_deps.get(key) if raw.get("workspace") else raw
                if isinstance(source, dict) and isinstance(source.get("package"), str):
                    name = source["package"]
            yield name, raw, key


def dep_specs(manifest: dict, workspace_deps: dict):
    """Effective spec per package, merged the way Cargo unifies features: a package listed in several
    tables (normal, build, per-target) gets the union of their features, and its default features
    are on if any entry leaves them on. Also returns the dependency keys each package is listed under."""
    specs, keys = {}, {}
    for name, raw, key in _deps(manifest, workspace_deps):
        s = _spec(raw, workspace_deps, key)
        if name in specs:
            s = DepSpec(specs[name].default_features or s.default_features, specs[name].features | s.features)
        specs[name] = s
        keys.setdefault(name, set()).add(key)
    return specs, keys


def _forwarded(manifest: dict, dep) -> dict:
    """Map each crate feature to the features it enables on dependency `dep` (a key, or a set of keys
    for a renamed or repeated dependency), following crate features transitively."""
    table = _table(manifest.get("features"))
    names = {dep} if isinstance(dep, str) else set(dep)

    def walk(feat, seen):
        out = set()
        for item in _strs(table.get(feat)):
            if "/" in item:
                name, f = item.split("/", 1)
                if name.rstrip("?") in names:
                    out.add(f)
            elif item in table and item not in seen:
                out |= walk(item, seen | {item})
        return out

    return {feat: walk(feat, {feat}) for feat in table}


def _iroh_findings(iroh: DepSpec, rel: str, via: str = ""):
    ring_on = iroh.default_features or IROH_DEFAULT_TLS in iroh.features
    if IROH_PQ_TLS in iroh.features and ring_on:
        yield Finding(
            "PQ001", "high", rel,
            "iroh requests `tls-aws-lc-rs` but `tls-ring` is also enabled" + via +
            "; the preset installs ring, so ML-KEM is never offered.",
            FIX_IROH)
    elif ring_on and IROH_PQ_TLS not in iroh.features:
        yield Finding(
            "PQ002", "medium", rel,
            "iroh uses only the ring provider" + via + ": transport key exchange is classical (X25519).",
            FIX_IROH)


def _dep_line(text: str, keys) -> int:
    """1-based line where one of the dependency `keys` is declared, or None. Covers
    `key = ...` inside a dependency table and `[dependencies.key]` / `[target.'...'.dependencies.key]`."""
    names = "|".join(re.escape(k) for k in sorted(keys))
    entry = re.compile(r'^\s*(?:"(?:%s)"|(?:%s))\s*=' % (names, names))
    header = re.compile(r'^\s*\[(?:.*\.)?(?:build-)?dependencies\.(?:"(?:%s)"|(?:%s))\s*\]' % (names, names))
    in_deps = False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0]
        if header.match(line) and not line.lstrip().startswith("[workspace"):
            return i
        if line.lstrip().startswith("["):
            in_deps = bool(re.match(r"^\s*\[(?:.*\.)?(?:build-)?dependencies\s*\]", line)) \
                and not line.lstrip().startswith("[workspace")
        elif in_deps and entry.match(line):
            return i
    return None


_IGNORE = re.compile(r"#\s*pqaudit:\s*ignore\b([^#\n]*)", re.I)
_RULE_ID = re.compile(r"PQ\d{3}R?", re.I)


def ignored_rules(text: str) -> set:
    """Rules switched off for one manifest by `# pqaudit: ignore PQ002, PQ004` comments. A rule id
    also covers its `--resolve` variant (PQ002 covers PQ002R). Ids must be listed: a bare
    `# pqaudit: ignore` does nothing, so nothing is silenced by accident."""
    rules = set()
    for m in _IGNORE.finditer(text):
        rules |= {r.upper() for r in _RULE_ID.findall(m.group(1))}
    return rules


def is_excluded(rel_parts, patterns) -> bool:
    """True if a path (given as its parts relative to the scan root) falls under one of the
    glob `patterns`. A pattern matches a directory at any depth by name (`vendor`, `*-sys`)
    or by its path from the root (`crates/legacy`, `examples/*`); everything below a matched
    directory is excluded too."""
    for i in range(1, len(rel_parts) + 1):
        prefix = "/".join(rel_parts[:i])
        for pat in patterns:
            pat = pat.replace("\\", "/").strip("/")
            if pat and (fnmatch.fnmatchcase(prefix, pat) or fnmatch.fnmatchcase(rel_parts[i - 1], pat)):
                return True
    return False


def find_manifests(root: Path, exclude=()):
    for p in sorted(root.rglob("Cargo.toml")):
        parts = p.relative_to(root).parts
        if not SKIP_DIRS.intersection(parts) and not is_excluded(parts, exclude):
            yield p


def _rust_sources(crate_dir: Path):
    for p in crate_dir.rglob("*.rs"):
        rel = p.relative_to(crate_dir).parts
        if not SKIP_DIRS.intersection(rel):
            yield p


_IMPLICIT = re.compile(r"\bEndpoint::builder\s*\(|\bClientConfig::builder\s*\(\s*\)|\bServerConfig::builder\s*\(\s*\)")
_EXPLICIT = re.compile(r"\.crypto_provider\s*\(|builder_with_provider\s*\(")


def _workspace_deps(mpath: Path, cache: dict) -> dict:
    """[workspace.dependencies] of the nearest manifest at or above `mpath` that has a [workspace]
    table, which is the workspace Cargo uses for that package."""
    for d in [mpath.parent, *mpath.parent.parents]:
        cand = d / "Cargo.toml"
        if cand not in cache:
            try:
                ws = _load(cand).get("workspace") if cand.exists() else None
            except ManifestError:
                ws = None                      # reported as PQ000 when that manifest is scanned
            cache[cand] = _table(ws) if ws is not None else None
        if cache[cand] is not None:
            return _table(cache[cand].get("dependencies"))
    return {}


def scan_static(root: Path, suppressed: list = None, exclude=()):
    """Findings for every manifest under `root`. Findings switched off by a `# pqaudit: ignore`
    comment in their manifest are left out, and appended to `suppressed` if a list is given.
    Manifests under a directory matching one of the `exclude` globs are not audited."""
    root = Path(root).resolve()
    findings = []
    ws_cache = {}

    for mpath in find_manifests(root, exclude):
        start = len(findings)
        _scan_manifest(root, mpath, ws_cache, findings)
        if len(findings) == start:
            continue
        try:
            text = mpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        off = ignored_rules(text)
        kept = []
        for f in findings[start:]:
            if f.rule != "PQ000" and f.rule in off:
                if suppressed is not None:
                    suppressed.append(f)
            else:
                kept.append(f)
        findings[start:] = kept
    return findings


def _scan_manifest(root: Path, mpath: Path, ws_cache: dict, findings: list):
    rel = str(mpath.relative_to(root)).replace("\\", "/")
    try:
        manifest = _load(mpath)
    except ManifestError as e:
        findings.append(Finding(
            "PQ000", "info", rel,
            f"this manifest could not be read, so it was not audited ({e}).",
            "Fix the file so that `cargo metadata` accepts it, then run pqaudit again."))
        return
    if "package" not in manifest:
        return
    workspace_deps = _workspace_deps(mpath, ws_cache)
    deps, keys = dep_specs(manifest, workspace_deps)
    text = mpath.read_text(encoding="utf-8", errors="replace")

    iroh = deps.get("iroh")
    if iroh:
        # iroh TLS features can also be switched on from this crate's own [features] table
        fwd = _forwarded(manifest, keys["iroh"])
        base = DepSpec(iroh.default_features, iroh.features | fwd.get("default", set()))
        found = list(_iroh_findings(base, rel))
        touching = sorted(f for f, extra in fwd.items() if extra and f != "default")
        if not found and touching:
            # worst case: Cargo unifies every feature some dependent may switch on
            union = base.features.union(*(fwd[f] for f in touching))
            via = " when crate features " + ", ".join(f"`{f}`" for f in touching) + " are enabled"
            found = list(_iroh_findings(DepSpec(base.default_features, union), rel, via))
        iroh_line = _dep_line(text, keys["iroh"])
        for f in found:
            f.line = iroh_line
        findings += found

    rustls = deps.get("rustls")
    if rustls and not rustls.default_features and rustls.features & RUSTLS_AWS \
            and RUSTLS_PREFER_PQ not in rustls.features:
        findings.append(Finding(
            "PQ003", "medium", rel,
            "rustls uses aws-lc-rs without `prefer-post-quantum`: ML-KEM is offered after X25519, "
            "so most handshakes stay classical.",
            FIX_RUSTLS, _dep_line(text, keys["rustls"])))

    if iroh or rustls:
        implicit = explicit = False
        for src in _rust_sources(mpath.parent):
            code = src.read_text(encoding="utf-8", errors="ignore")
            implicit = implicit or bool(_IMPLICIT.search(code))
            explicit = explicit or bool(_EXPLICIT.search(code))
        if implicit and not explicit:
            findings.append(Finding(
                "PQ004", "info", rel,
                "TLS/QUIC endpoints are built without an explicit crypto provider; "
                "the key-exchange policy depends on which Cargo features happen to unify.",
                FIX_PROVIDER))


class ResolveError(RuntimeError):
    """`cargo metadata` failed (for example no or stale Cargo.lock with --locked)."""


def scan_resolved(root: Path, cargo: str = None):
    """Authoritative check of resolved features via `cargo metadata`. Returns None if cargo is
    missing and raises ResolveError if it fails."""
    cargo = cargo or shutil.which("cargo")
    if not cargo:
        return None
    proc = subprocess.run([cargo, "metadata", "--format-version", "1", "--locked"],
                          cwd=root, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ResolveError(f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()[-500:]}")
    out = proc.stdout
    meta = json.loads(out)
    names = {p["id"]: (p["name"], p["version"]) for p in meta["packages"]}
    findings = []
    for node in meta["resolve"]["nodes"]:
        name, version = names[node["id"]]
        feats = set(node.get("features", []))
        if name == "iroh" and IROH_DEFAULT_TLS in feats:
            sev, rule = ("high", "PQ001R") if IROH_PQ_TLS in feats else ("medium", "PQ002R")
            findings.append(Finding(rule, sev, f"{name} {version} (resolved)",
                                    f"resolved iroh features include `tls-ring`: {sorted(feats)}",
                                    FIX_IROH))
        if name == "rustls" and feats & RUSTLS_AWS and RUSTLS_PREFER_PQ not in feats:
            findings.append(Finding("PQ003R", "medium", f"{name} {version} (resolved)",
                                    "resolved rustls has aws-lc-rs without `prefer-post-quantum`",
                                    FIX_RUSTLS))
    return findings


def to_json(findings) -> str:
    """Findings as a JSON list. `line` is present only when known, so findings without one
    (such as those from --resolve, which name a package) keep their original shape."""
    rows = []
    for f in findings:
        row = asdict(f)
        if row["line"] is None:
            del row["line"]
        rows.append(row)
    return json.dumps(rows, indent=2)


SEVERITY_ORDER = {"info": 0, "medium": 1, "high": 2}


# --------------------------------------------------------------------------- baseline

class BaselineError(ValueError):
    """The baseline file cannot be read or is not a pqaudit baseline."""


def fingerprint(f) -> str:
    """Stable identity of a finding: rule, manifest and message (not the fix text, which
    may be reworded between pqaudit versions without the problem changing)."""
    key = "\x1f".join((f.rule, f.manifest.replace("\\", "/"), f.message))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def baseline_json(findings) -> str:
    """Baseline file content: one entry per finding, sorted so the file diffs cleanly."""
    entries = sorted({(f.rule, f.manifest, fingerprint(f)) for f in findings})
    return json.dumps({"tool": "pqaudit", "version": 1,
                       "findings": [{"rule": r, "manifest": m, "fingerprint": fp} for r, m, fp in entries]},
                      indent=2) + "\n"


def load_baseline(path: Path) -> set:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise BaselineError(f"cannot read baseline {path}: {e}") from e
    if not (isinstance(data, dict) and data.get("tool") == "pqaudit" and data.get("version") == 1
            and isinstance(data.get("findings"), list)):
        raise BaselineError(f"{path} is not a pqaudit baseline (version 1)")
    fps = set()
    for entry in data["findings"]:
        if not (isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str)):
            raise BaselineError(f"{path}: every finding needs a fingerprint string")
        fps.add(entry["fingerprint"])
    return fps


def apply_baseline(findings, known: set):
    """Split findings into new ones and ones already in the baseline. Also returns the
    number of baseline entries that no longer match anything (fixed since)."""
    new, suppressed, seen = [], 0, set()
    for f in findings:
        fp = fingerprint(f)
        if fp in known:
            suppressed += 1
            seen.add(fp)
        else:
            new.append(f)
    return new, suppressed, len(known - seen)

RULE_TEXT = {
    "PQ000": "Cargo.toml could not be read, so it was not audited",
    "PQ001": "iroh requests aws-lc-rs but ring is also enabled, so ML-KEM is never offered",
    "PQ002": "iroh uses only the ring provider: transport key exchange is classical",
    "PQ003": "rustls uses aws-lc-rs without prefer-post-quantum, so most handshakes stay classical",
    "PQ004": "TLS/QUIC endpoint built without an explicit crypto provider",
}
RULE_SEVERITY = {"PQ000": "info", "PQ001": "high", "PQ002": "medium", "PQ003": "medium", "PQ004": "info"}
RESOLVED_RULES = ("PQ001R", "PQ002R", "PQ003R")       # the same problems, confirmed by --resolve


def parse_rules(text: str) -> set:
    """Rule ids from a comma-separated list such as "PQ002,pq004". Raises ValueError for an id
    pqaudit does not have."""
    rules = {r.strip().upper() for r in text.split(",") if r.strip()}
    unknown = sorted(r for r in rules if r not in RULE_TEXT and r not in RESOLVED_RULES)
    if unknown or not rules:
        raise ValueError(f"unknown rule {', '.join(unknown) or '(none)'}; known rules: "
                         + ", ".join([*RULE_TEXT, *RESOLVED_RULES]))
    return rules


def filter_rules(findings, select: set = None, ignore: set = None):
    """Keep findings whose rule is in `select` (if given) and not in `ignore`. A static rule id
    also stands for its --resolve variant, so PQ002 covers PQ002R."""
    def covered(rule, rules):
        return rule in rules or (rule.endswith("R") and rule[:-1] in rules)

    return [f for f in findings
            if (select is None or covered(f.rule, select)) and not (ignore and covered(f.rule, ignore))]


def rules_table() -> str:
    """The rules, their severities and what they mean, for --list-rules."""
    lines = [f"{rule}  {RULE_SEVERITY[rule]:<6}  {text}" for rule, text in RULE_TEXT.items()]
    lines.append("")
    lines.append(f"{', '.join(RESOLVED_RULES)}: the same problems as PQ001-PQ003, confirmed against the "
                 "features Cargo resolved (--resolve).")
    return "\n".join(lines)


_SARIF_LEVEL = {"high": "error", "medium": "warning", "info": "note"}
_SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "info": "2.0"}   # GitHub code-scanning scale


def to_sarif(findings, version: str = "0.1.0") -> str:
    """SARIF 2.1.0 log for GitHub code scanning and other SARIF viewers. Findings from
    --resolve (rule ids ending in R) name a package, not a file, so they are reported
    against the root Cargo.toml with the package in the message."""
    rules, index = [], {}
    for f in findings:
        if f.rule in index:
            continue
        index[f.rule] = len(rules)
        resolved = f.rule.endswith("R")
        text = RULE_TEXT.get(f.rule[:-1] if resolved else f.rule, f.rule)
        rules.append({
            "id": f.rule,
            "name": f.rule,
            "shortDescription": {"text": text + (" (confirmed by cargo metadata)" if resolved else "")},
            "help": {"text": f.fix},
            "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
            "properties": {"security-severity": _SECURITY_SEVERITY[f.severity],
                           "tags": ["security", "post-quantum"]},
        })
    results = []
    for f in findings:
        on_file = f.manifest.endswith("Cargo.toml")
        results.append({
            "ruleId": f.rule,
            "ruleIndex": index[f.rule],
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f.message if on_file else f"{f.manifest}: {f.message}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.manifest if on_file else "Cargo.toml"},
                **({"region": {"startLine": f.line}} if on_file and f.line else {})}}],
        })
    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "pqaudit", "version": version, "rules": rules}},
                  "results": results}],
    }
    return json.dumps(log, indent=2)


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(findings) -> str:
    """Markdown report for a pull request comment or a GitHub job summary ($GITHUB_STEP_SUMMARY)."""
    if not findings:
        return "### pqaudit\n\nNo findings: post-quantum key exchange is not being disabled by the Cargo configuration.\n"
    counts = {s: sum(f.severity == s for f in findings) for s in ("high", "medium", "info")}
    lines = ["### pqaudit", "",
             f"{len(findings)} finding(s): " + ", ".join(f"{n} {s}" for s, n in counts.items() if n), "",
             "| severity | rule | location | problem |", "| --- | --- | --- | --- |"]
    for f in findings:
        where = f"{f.manifest}:{f.line}" if f.line else f.manifest
        lines.append(f"| {f.severity} | {f.rule} | `{_md(where)}` | {_md(f.message)} |")
    fixes = {}
    for f in findings:
        fixes.setdefault(f.rule, f.fix)
    lines.append("")
    for rule, fix in fixes.items():
        base = RULE_TEXT.get(rule.rstrip("R"), rule)
        lines += [f"<details><summary>How to fix {rule}: {base}</summary>", "", "```", fix, "```", "", "</details>"]
    return "\n".join(lines) + "\n"


def to_text(findings) -> str:
    """The plain report: one block per finding with its fix, then the count."""
    blocks = []
    for f in findings:
        where = f"{f.manifest}:{f.line}" if f.line else f.manifest
        blocks.append(f"[{f.severity.upper()}] {f.rule} {where}\n  {f.message}\n  fix:\n    "
                      + f.fix.replace("\n", "\n    ") + "\n\n")
    return "".join(blocks) + f"{len(findings)} finding(s)\n"


_GITHUB_LEVEL = {"high": "error", "medium": "warning", "info": "notice"}


def _gh_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _gh_property(text: str) -> str:
    return _gh_data(text).replace(":", "%3A").replace(",", "%2C")


def to_github(findings) -> str:
    """GitHub Actions workflow commands, one per finding: printed in a job step they become
    annotations on the Cargo.toml line in the pull request. Findings from --resolve name a
    package, so they are attached to the root Cargo.toml with the package in the message."""
    lines = []
    for f in findings:
        on_file = f.manifest.endswith("Cargo.toml")
        props = [f"file={_gh_property(f.manifest if on_file else 'Cargo.toml')}"]
        if on_file and f.line:
            props.append(f"line={f.line}")
        props.append(f"title={_gh_property('pqaudit ' + f.rule)}")
        message = f.message if on_file else f"{f.manifest}: {f.message}"
        lines.append(f"::{_GITHUB_LEVEL[f.severity]} {','.join(props)}::{_gh_data(message)}")
    return "".join(line + "\n" for line in lines)


RULE_WHY = {
    "PQ000": "A manifest that is unreadable or not valid TOML is skipped, so a problem in that crate "
             "would go unnoticed. It is reported so that a broken file never looks like a clean audit.",
    "PQ001": "Cargo features are additive. iroh's default features include `tls-ring`, and its presets "
             "install the ring provider whenever `tls-ring` is enabled, even when `tls-aws-lc-rs` is "
             "enabled as well. ring has no ML-KEM, so the hybrid group the crate asked for is never "
             "offered and every handshake is classical. Nothing warns about this at build or run time.",
    "PQ002": "rustls offers the hybrid X25519MLKEM768 group only through its aws-lc-rs provider. With "
             "only ring enabled, transport key exchange is X25519: traffic recorded today can be "
             "decrypted once a large quantum computer exists.",
    "PQ003": "Without `prefer-post-quantum` rustls lists X25519 ahead of X25519MLKEM768. A client then "
             "sends a classical key share first and most servers accept it, so the hybrid group is "
             "available but rarely negotiated.",
    "PQ004": "A builder that is not given a crypto provider uses the process default, which depends on "
             "which Cargo features happen to unify across the dependency graph. Adding an unrelated "
             "dependency can change the key exchange without any change to this crate.",
}
RULE_FIX = {
    "PQ000": "Fix the file so that `cargo metadata` accepts it, then run pqaudit again.",
    "PQ001": FIX_IROH, "PQ002": FIX_IROH, "PQ003": FIX_RUSTLS, "PQ004": FIX_PROVIDER,
}


def explain_rule(rule: str) -> str:
    """What one rule means, why it matters and how to fix it, for --explain. Raises ValueError
    for an id pqaudit does not have."""
    rule = rule.strip().upper()
    base = rule[:-1] if rule in RESOLVED_RULES else rule
    if base not in RULE_TEXT:
        raise ValueError(f"unknown rule {rule or '(none)'}; known rules: "
                         + ", ".join([*RULE_TEXT, *RESOLVED_RULES]))
    lines = [f"{rule} ({RULE_SEVERITY[base]}): {RULE_TEXT[base]}", ""]
    if rule != base:
        lines += [f"{rule} is {base} confirmed against the features Cargo resolved (--resolve): it names "
                  "the package and version in the dependency graph rather than a manifest.", ""]
    lines += ["why it matters:", "  " + RULE_WHY[base], "", "fix:", *("  " + line if line else "" for line in RULE_FIX[base].splitlines()), "",
              f"accept it in place with a comment in the Cargo.toml: # pqaudit: ignore {base}"
              if base != "PQ000" else "PQ000 cannot be switched off with an ignore comment."]
    return "\n".join(lines)
