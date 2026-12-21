import shutil
import subprocess
import tarfile

import pytest
from conftest import NOW, make_cfg

from feedhub import cli, worker
from feedhub.mirror import Mirror, Miss, export_bundle, import_bundle, split_url
from feedhub.store import Store


def filled(tmp_path, net, name="hq"):
    (tmp_path / name).mkdir()
    cfg = make_cfg(tmp_path / name)
    store = Store(cfg.database)
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    m.work_queue(now=NOW)
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    return cfg, store


def offline(tmp_path, name="plant"):
    (tmp_path / name).mkdir()
    cfg = make_cfg(tmp_path / name, mirror={"offline": True})
    return cfg, Store(cfg.database)


def test_roundtrip_to_an_offline_copy(tmp_path, net):
    cfg, store = filled(tmp_path, net)
    dest = tmp_path / "b.tar"
    n = export_bundle(cfg, store, dest)
    assert n == len(store.objects())
    with tarfile.open(dest) as tar:
        names = tar.getnames()
    assert "manifest.json" in names and all(x.startswith(("manifest", "objects/")) for x in names)
    pcfg, pstore = offline(tmp_path)
    counts = import_bundle(pcfg, pstore, dest)
    assert counts == {"imported": n, "skipped": 0}
    m = Mirror(pcfg, pstore, net)
    calls = len(net.calls)
    obj, _ = m.get("ubuntu.com", "security/cves/CVE-2026-0001.json")
    assert obj["status"] == 200 and len(net.calls) == calls
    assert obj["origin_fetched_at"] == "2026-12-21T10:00:00Z"  # how old the data really is
    assert pstore.epss_count() == 2  # the EPSS table follows the bulk file
    with pytest.raises(Miss):
        m.get("ubuntu.com", "security/cves/CVE-2000-0001.json")
    assert import_bundle(pcfg, pstore, dest) == {"imported": 0, "skipped": n}


def test_tampered_body_is_refused(tmp_path, net):
    cfg, store = filled(tmp_path, net)
    dest = tmp_path / "b.tar"
    export_bundle(cfg, store, dest)
    bad = tmp_path / "bad.tar"
    with tarfile.open(dest) as src, tarfile.open(bad, "w") as out:
        for member in src.getmembers():
            f = src.extractfile(member)
            if member.name.startswith("objects/") and member.name != "manifest.json":
                import gzip
                import io
                data = gzip.compress(b"tampered")
                member.size = len(data)
                out.addfile(member, io.BytesIO(data))
            else:
                out.addfile(member, f)
    pcfg, pstore = offline(tmp_path)
    with pytest.raises(ValueError, match="does not match"):
        import_bundle(pcfg, pstore, bad)


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_signed_bundle(tmp_path, net):
    cfg, store = filled(tmp_path, net)
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "feedhub", "-f", str(key)], check=True)
    signers = tmp_path / "allowed_signers"
    signers.write_text("feedhub " + (tmp_path / "key.pub").read_text())
    dest = tmp_path / "b.tar"
    export_bundle(cfg, store, dest, sign_key=str(key))
    pcfg, pstore = offline(tmp_path)
    assert import_bundle(pcfg, pstore, dest, allowed_signers=str(signers))["imported"] > 0
    unsigned = tmp_path / "u.tar"
    export_bundle(cfg, store, unsigned)
    pcfg2, pstore2 = offline(tmp_path, "plant2")
    with pytest.raises(ValueError, match="not signed"):
        import_bundle(pcfg2, pstore2, unsigned, allowed_signers=str(signers))
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    forged = tmp_path / "f.tar"
    export_bundle(cfg, store, forged, sign_key=str(other))
    with pytest.raises(ValueError, match="signature not valid"):
        import_bundle(pcfg2, pstore2, forged, allowed_signers=str(signers))


def test_incremental_since(tmp_path, net):
    cfg, store = filled(tmp_path, net)
    import datetime
    assert export_bundle(cfg, store, tmp_path / "x.tar", since=NOW + datetime.timedelta(days=1)) == 0


def test_cli_bundle_and_check_config(tmp_path, net, capsys):
    cfg, store = filled(tmp_path, net)
    import yaml
    conf = tmp_path / "hq.yml"
    conf.write_text(yaml.safe_dump({"database": cfg.database, "mirror": {"extra_sources": [
        {"name": "fortinet", "kind": "rss", "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml"}]}}))
    assert cli.main(["--config", str(conf), "check-config"]) == 0
    out = capsys.readouterr().out
    assert "mirror: on (origins); sources: wid, kev, epss, fortinet" in out and "events: on" in out
    assert cli.main(["--config", str(conf), "bundle", "export", str(tmp_path / "c.tar")]) == 0
    (tmp_path / "p").mkdir()
    pconf = tmp_path / "p.yml"
    pconf.write_text(yaml.safe_dump({"database": str(tmp_path / "p" / "f.db"), "mirror": {"offline": True}}))
    assert cli.main(["--config", str(pconf), "bundle", "import", str(tmp_path / "c.tar")]) == 0
    assert "imported" in capsys.readouterr().out
    assert split_url("https://a.example/b?c=d") == ("a.example", "b", "c=d")
