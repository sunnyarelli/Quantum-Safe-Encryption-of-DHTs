"""Ecosystem study: post-quantum key-exchange readiness of crates that depend on iroh.

Downloads the latest published version of every reverse dependency of `iroh` from crates.io,
extracts only Cargo.toml and *.rs files (nothing is built or executed), and classifies each crate:

  A  pq-preferred     explicit PQ provider in source (X25519MLKEM768 in kx_groups, or the
                      rustls-post-quantum crate), or rustls `prefer-post-quantum` with aws-lc-rs only
  B  pq-not-preferred aws-lc-rs only; ML-KEM offered after X25519, so links stay classical
  C  silent-downgrade tls-aws-lc-rs requested but tls-ring also enabled (defaults on) and no explicit
                      provider in source: the ring provider wins and ML-KEM is never offered
  D  classical-only   ring only, no PQ provider
  -  other            iroh < 1.0 (no TLS-provider features), or the manifest could not be parsed

Published manifests are normalised (workspace inheritance resolved), so a static read is
meaningful. Feature unification with *other* dependencies can only add tls-ring, so the C count
is a lower bound.

    python study/ecosystem.py --cache <dir>      # writes bench/ecosystem.md (aggregates only)
"""
import argparse
import io
import json
import re
import tarfile
import time
import urllib.request
from collections import Counter
from pathlib import Path, PurePosixPath

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from pqaudit.scan import DepSpec, _forwarded, dep_specs

UA = {"User-Agent": "pq-readiness-study (sunnyarelli@gmail.com)"}
API = "https://crates.io/api/v1/crates/iroh/reverse_dependencies?per_page=100&page={}"
DL = "https://static.crates.io/crates/{0}/{0}-{1}.crate"
ROOT = Path(__file__).resolve().parents[1]


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def reverse_deps():
    out, page = {}, 1
    while True:
        data = json.loads(get(API.format(page)))
        vers = {v["id"]: (v["crate"], v["num"]) for v in data["versions"]}
        for d in data["dependencies"]:
            crate, num = vers[d["version_id"]]
            out[crate] = (num, d["req"])
        if page * 100 >= data["meta"]["total"]:
            return out
        page += 1
        time.sleep(1.0)  # crates.io crawler policy: at most 1 request per second


def safe_extract(blob: bytes, dest: Path):
    """Extract only <top>/Cargo.toml and <top>/**/*.rs, refusing unsafe paths."""
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf.getmembers():
            p = PurePosixPath(m.name)
            # A backslash or drive colon is a path separator on Windows, so it could step out of dest.
            if (not m.isfile() or p.is_absolute() or ".." in p.parts or len(p.parts) < 2
                    or "\\" in m.name or ":" in m.name):
                continue
            rel = PurePosixPath(*p.parts[1:])
            if not (str(rel) == "Cargo.toml" or rel.suffix == ".rs"):
                continue
            target = dest.joinpath(*rel.parts)
            if not target.resolve().is_relative_to(dest.resolve()):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tf.extractfile(m).read())


EXPLICIT_PQ = re.compile(r"X25519MLKEM768|rustls_post_quantum|MLKEM768")
EXPLICIT_PROVIDER = re.compile(r"\.crypto_provider\s*\(|builder_with_provider\s*\(")
RING_PROVIDER = re.compile(r"crypto::ring::default_provider\s*\(")
AWS_PROVIDER = re.compile(r"crypto::aws_lc_rs::")


def major(req: str) -> int:
    m = re.search(r"(\d+)", req)
    return int(m.group(1)) if m else 0


def classify(crate_dir: Path, req: str, all_features: bool = False) -> str:
    """Effective policy with the crate's default features, or with every crate feature enabled."""
    try:
        manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
    except Exception:
        return "-"
    deps, keys = dep_specs(manifest, {})
    iroh, rustls = deps.get("iroh"), deps.get("rustls")
    if iroh is None or major(req) < 1:
        return "-"
    # iroh features can also be switched on through the crate's own [features] table
    fwd = _forwarded(manifest, keys["iroh"])
    extra = set().union(*fwd.values()) if all_features and fwd else fwd.get("default", set())
    iroh = DepSpec(iroh.default_features, iroh.features | extra)
    src = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in crate_dir.rglob("*.rs"))
    explicit_pq = bool(EXPLICIT_PQ.search(src)) or "rustls-post-quantum" in deps
    custom_provider = bool(EXPLICIT_PROVIDER.search(src))
    ring = iroh.default_features or "tls-ring" in iroh.features
    aws = "tls-aws-lc-rs" in iroh.features
    if explicit_pq:
        return "A"
    if custom_provider and RING_PROVIDER.search(src) and not AWS_PROVIDER.search(src):
        return "D"  # passes rustls' ring provider explicitly: no ML-KEM
    if custom_provider:
        return "X"
    if not ring and not aws:
        return "E"
    if aws and not ring:
        # rustls' default features include prefer-post-quantum (rustls >= 0.23.27)
        prefer = rustls is not None and (rustls.default_features or "prefer-post-quantum" in rustls.features)
        return "A" if prefer else "B"
    if aws and ring:
        return "C"
    return "D"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, required=True, help="directory for downloaded data (untrusted)")
    ap.add_argument("--private-out", type=Path, required=True, help="per-crate results (keep private)")
    ap.add_argument("--offline", action="store_true",
                    help="reuse the crate list in --private-out and the cache instead of querying crates.io")
    args = ap.parse_args()
    if args.offline:
        prev = json.loads(args.private_out.read_text(encoding="utf-8"))
        deps = {c: (r["version"], r["req"]) for c, r in prev.items() if "error" not in r}
        failed = {c: r for c, r in prev.items() if "error" in r}
    else:
        deps, failed = reverse_deps(), {}
    results = dict(failed)
    for i, (crate, (num, req)) in enumerate(sorted(deps.items())):
        d = args.cache / f"{crate}-{num}"
        if not (d / "Cargo.toml").exists():
            try:
                safe_extract(get(DL.format(crate, num)), d)
            except Exception as e:  # yanked or unavailable
                results[crate] = {"version": num, "req": req, "class": "-", "error": str(e)[:80]}
                continue
            time.sleep(0.2)
        results[crate] = {"version": num, "req": req, "class": classify(d, req),
                          "class_all_features": classify(d, req, all_features=True)}
    args.private_out.write_text(json.dumps(results, indent=1), encoding="utf-8")

    counts = Counter(r["class"] for r in results.values())
    decided = sum(counts[k] for k in "ABCD")
    modern = decided + counts["E"] + counts["X"]
    labels = {"A": "PQ preferred", "B": "PQ available, not preferred",
              "C": "silent downgrade (PQ requested, ring wins)", "D": "classical only (ring provider)",
              "E": "no TLS provider selected by the crate (types only / provided elsewhere)",
              "X": "custom provider in code (manual review)", "-": "iroh < 1.0 or unparsable"}
    lines = [f"Reverse dependencies of iroh on crates.io: {len(results)} crates "
             f"({modern} on iroh >= 1.0; {decided} with a determinable transport policy).",
             "Crate default features are followed, including iroh features forwarded through `[features]`.", "",
             "| Class | Crates | Share of determinable |", "|---|---|---|"]
    for k in "ABCDEX-":
        share = f"{100 * counts[k] / decided:.1f} %" if k in "ABCD" and decided else "—"
        lines.append(f"| {k}: {labels[k]} | {counts[k]} | {share} |")
    classical = counts["B"] + counts["C"] + counts["D"]
    lines.append("")
    lines.append(f"Classical key exchange (B + C + D): {classical} of {decided} determinable crates "
                 f"({100 * classical / max(1, decided):.1f} %).")
    worst = Counter(r.get("class_all_features", r["class"]) for r in results.values())
    lines.append(f"With every optional crate feature enabled, class C (silent downgrade) rises to {worst['C']}.")
    (ROOT / "bench" / "ecosystem.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
