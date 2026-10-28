from pqaudit import scan_static


def make_crate(root, manifest, src="fn main() {}\n", workspace=None):
    if workspace is not None:
        (root / "Cargo.toml").write_text(workspace)
        crate = root / "net"
    else:
        crate = root
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text('[package]\nname = "net"\nversion = "0.1.0"\n\n' + manifest)
    (crate / "src" / "lib.rs").write_text(src)
    return root


IMPLICIT_SRC = "let ep = Endpoint::builder(Minimal).bind().await?;\n"
EXPLICIT_SRC = "let ep = Endpoint::builder(Minimal).crypto_provider(Arc::new(p)).bind().await?;\n"
WORKSPACE = '[workspace]\nmembers = ["net"]\n\n[workspace.dependencies]\n'


def rules(findings):
    return sorted(f.rule for f in findings)


def test_workspace_defaults_silently_keep_ring(tmp_path):
    make_crate(tmp_path,
               '[dependencies]\niroh = { workspace = true, features = ["tls-aws-lc-rs"] }\n',
               IMPLICIT_SRC, WORKSPACE + 'iroh = "1.0.0"\n')
    found = scan_static(tmp_path)
    assert rules(found) == ["PQ001", "PQ004"]
    assert found[0].manifest == "net/Cargo.toml"


def test_member_cannot_undo_workspace_defaults(tmp_path):
    make_crate(tmp_path,
               '[dependencies]\niroh = { workspace = true, default-features = false, features = ["tls-aws-lc-rs"] }\n',
               EXPLICIT_SRC, WORKSPACE + 'iroh = "1.0.0"\n')
    assert rules(scan_static(tmp_path)) == ["PQ001"]


def test_correct_configuration_is_clean(tmp_path):
    make_crate(tmp_path,
               '[dependencies]\n'
               'iroh = { version = "1", default-features = false, features = ["tls-aws-lc-rs"] }\n'
               'rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum"] }\n',
               EXPLICIT_SRC)
    assert scan_static(tmp_path) == []


def test_ring_only_is_classical(tmp_path):
    make_crate(tmp_path, '[dependencies]\niroh = "1"\n', EXPLICIT_SRC)
    assert rules(scan_static(tmp_path)) == ["PQ002"]


def test_rustls_without_prefer_pq(tmp_path):
    make_crate(tmp_path,
               '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["aws_lc_rs"] }\n')
    assert rules(scan_static(tmp_path)) == ["PQ003"]


def test_target_specific_and_renamed_dependency(tmp_path):
    make_crate(tmp_path,
               '[target.\'cfg(unix)\'.dependencies]\n'
               'quic = { package = "iroh", version = "1", features = ["tls-aws-lc-rs"] }\n',
               EXPLICIT_SRC)
    assert rules(scan_static(tmp_path)) == ["PQ001"]


def test_iroh_features_forwarded_through_crate_features(tmp_path):
    make_crate(tmp_path,
               '[features]\nring = ["iroh/tls-ring"]\npq = ["iroh?/tls-aws-lc-rs"]\n\n'
               '[dependencies]\niroh = { version = "1", default-features = false }\n',
               IMPLICIT_SRC)
    found = scan_static(tmp_path)
    assert rules(found) == ["PQ001", "PQ004"]
    assert "`pq`, `ring`" in [f for f in found if f.rule == "PQ001"][0].message


def test_default_crate_feature_chain_enables_ring(tmp_path):
    make_crate(tmp_path,
               '[features]\ndefault = ["net"]\nnet = ["iroh/tls-ring"]\n\n'
               '[dependencies]\niroh = { version = "1", default-features = false }\n',
               EXPLICIT_SRC)
    assert rules(scan_static(tmp_path)) == ["PQ002"]


def test_dependency_listed_in_two_tables_is_unified(tmp_path):
    # Cargo merges both entries: the target table leaves iroh's defaults (tls-ring) on, so the
    # aws-lc-rs request in [dependencies] is silently overridden on that platform.
    make_crate(tmp_path,
               "[target.'cfg(unix)'.dependencies]\niroh = { version = \"1\", features = [\"metrics\"] }\n"
               '[dependencies]\niroh = { version = "1", default-features = false, features = ["tls-aws-lc-rs"] }\n')
    assert rules(scan_static(tmp_path)) == ["PQ001"]


def test_feature_forwarded_through_renamed_dependency(tmp_path):
    make_crate(tmp_path,
               '[dependencies]\nnet = { package = "iroh", version = "1", default-features = false, '
               'features = ["tls-aws-lc-rs"] }\n\n[features]\nring = ["net/tls-ring"]\n')
    found = scan_static(tmp_path)
    assert rules(found) == ["PQ001"] and "`ring`" in found[0].message
