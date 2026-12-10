# TechDetechtives threat intelligence tests. Copyright (c) 2026 TechDetechtives. MIT licence.
"""Run from the repository root:  python3 -m unittest discover -s intel/tests -v

Offline: every source is read from fixtures/, placed into a temporary mirror."""
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

INTEL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INTEL))

from td_intel import build, catalog, cli, install, lookup, parsers, sync  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MIRRORED = ["spamhaus-drop-v4", "feodo-c2", "threatfox", "urlhaus", "loldrivers", "misp", "cisa-kev", "epss"]


class Lab(unittest.TestCase):
    """A temporary TD_INTEL_HOME with the fixtures mirrored as if sync had run."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="td-intel-test-"))
        self.env = mock.patch.dict(os.environ, {
            "TD_INTEL_HOME": str(self.home), "TD_INTEL_LOCAL": str(FIXTURES / "local-indicators.txt"),
            "TD_INTEL_ALLOWLIST": str(FIXTURES / "allowlist.txt"), "TD_INTEL_ABUSECH_KEY": "test-key",
            "TD_INTEL_MISP_URL": "https://misp.example.invalid", "TD_INTEL_MISP_KEY": "test-key",
            "TD_INTEL_OFFLINE": "1"})
        self.env.start()
        self.sources = catalog.load()
        for source in self.sources:
            if source.id in MIRRORED:
                folder = source.mirror(self.home)
                folder.mkdir(parents=True)
                shutil.copy(FIXTURES / source.id, folder / "data")
                (folder / "meta.json").write_text(json.dumps({"fetched_at": catalog.utcnow()}))

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def built(self):
        return build.build(catalog.select(self.sources), self.home)


class Catalogue(unittest.TestCase):
    def test_catalogue_is_valid_and_licensed(self):
        sources = catalog.load()
        self.assertGreater(len(sources), 20)
        for source in sources:
            self.assertTrue(source.licence, source.id)
            if source.url:
                self.assertTrue(source.url.startswith("https://"), source.id)

    def test_keyed_sources_wait_for_their_key(self):
        with mock.patch.dict(os.environ, {"TD_INTEL_ABUSECH_KEY": ""}):
            threatfox = next(s for s in catalog.load() if s.id == "threatfox")
            self.assertEqual(threatfox.not_ready(), "set TD_INTEL_ABUSECH_KEY")

    def test_key_hidden_from_records(self):
        with mock.patch.dict(os.environ, {"TD_INTEL_ABUSECH_KEY": "secret123"}):
            urlhaus = next(s for s in catalog.load() if s.id == "urlhaus")
            self.assertIn("secret123", urlhaus.address())
            self.assertNotIn("secret123", urlhaus.shown_address())

    def test_bad_entries_refused(self):
        path = Path(tempfile.mkstemp(suffix=".yml")[1])
        path.write_text("sources:\n  - {id: x, kind: indicators, format: nope, url: 'http://a'}\n")
        with self.assertRaises(ValueError):
            catalog.load(path)
        path.unlink()


class Parsing(unittest.TestCase):
    def test_normalise(self):
        n = parsers.normalise
        self.assertEqual(n("1.2.3.4:443").value, "1.2.3.4")
        self.assertEqual(n("1.2.3.4/32").type, "ip")
        self.assertEqual(n("1.2.3.0/24").type, "cidr")
        self.assertEqual(n("Evil.Example.COM.").value, "evil.example.com")
        self.assertEqual(n("44D88612FEA8A8F36DE82E1278ABB02F").type, "md5")
        self.assertIsNone(n("not an indicator"))
        self.assertIsNone(n("abc", "sha256"))
        self.assertIsNone(n("ftp//broken", "url"))

    def test_spamhaus_metadata_line_skipped(self):
        values = [i.value for i in parsers.parse_spamhaus_json((FIXTURES / "spamhaus-drop-v4").read_bytes())]
        self.assertIn("1.10.16.0/20", values)
        self.assertEqual(len(values), 4)

    def test_urlhaus_only_online(self):
        values = [i.value for i in parsers.parse_urlhaus_csv((FIXTURES / "urlhaus").read_bytes())]
        self.assertEqual(len(values), 2)
        self.assertNotIn("http://old.example.net/x.exe", values)

    def test_epss_gzip(self):
        rows = {v.cve: v for v in parsers.parse_epss_csv((FIXTURES / "epss").read_bytes())}
        self.assertAlmostEqual(rows["CVE-2024-3400"].epss, 0.94336)


class Building(Lab):
    def test_outputs_and_guards(self):
        report = self.built()
        out = self.home / "out"
        zeek = (out / "zeek" / "intel.dat").read_text().splitlines()
        self.assertEqual(zeek[0], "#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice")
        values = {line.split("\t")[0]: line.split("\t") for line in zeek[1:]}
        for row in values.values():
            self.assertEqual(len(row), 5)
        # kept, with Zeek's URL form (no scheme)
        self.assertEqual(values["2.57.122.0/24"][1], "Intel::SUBNET")
        self.assertEqual(values["evil-c2.example.net"][4], "T")
        self.assertIn("payload.example.org/drop/load.ps1", values)
        self.assertIn("intel-test.techdetechtives.invalid", values)
        self.assertIn("01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd", values)
        # dropped: private, documentation range, too wide, allowlisted address and subdomain
        for gone in ("10.0.0.0/8", "192.168.1.20", "5.0.0.0/7", "162.243.103.246", "good.allowed.example.com",
                     "203.0.113.200", "198.51.100.0/24", "198.51.100.77/bins/mozi.m"):
            self.assertNotIn(gone, values)
        self.assertEqual(report["sources"]["spamhaus-drop-v4"]["dropped_why"],
                         {"reserved or private range": 1, "network too wide": 1})
        # merged across sources
        self.assertIn("feodo-c2", values["2.57.122.0/24"][2] + "".join(values.get("2.57.122.7", [""])))
        firewall = (out / "firewall" / "ipv4.txt").read_text()
        self.assertIn("2.57.122.0/24", firewall)
        self.assertNotIn("2.57.122.7\n", firewall)          # collapsed into the /24
        self.assertIn("evil-c2.example.net CNAME .", (out / "dns" / "rpz.zone").read_text())
        self.assertIn("table inet td_blocklist", (out / "firewall" / "td-blocklist.nft").read_text())

    def test_stale_copy_not_used(self):
        feodo = next(s for s in self.sources if s.id == "feodo-c2")
        (feodo.mirror(self.home) / "meta.json").write_text(json.dumps({"fetched_at": "2020-01-01T00:00:00+00:00"}))
        report = self.built()
        self.assertTrue(report["sources"]["feodo-c2"]["status"].startswith("too old"))
        self.assertNotIn("50.16.16.211", (self.home / "out" / "zeek" / "intel.dat").read_text())

    def test_lookup_local(self):
        self.built()
        self.assertTrue(lookup.local("2.57.122.99", self.home)["known"])          # inside a DROP network
        self.assertTrue(lookup.local("www.evil-c2.example.net", self.home)["known"])  # parent domain
        self.assertTrue(lookup.local("https://payload.example.org/drop/load.ps1", self.home)["known"])
        self.assertFalse(lookup.local("8.8.8.8", self.home)["known"])
        cve = lookup.local("cve-2024-3400", self.home)
        self.assertTrue(cve["vuln"]["kev"])
        self.assertAlmostEqual(cve["vuln"]["epss"], 0.94336)
        ransomware = lookup.local("CVE-2023-4966", self.home)
        self.assertEqual(ransomware["vuln"]["ransomware"], 1)

    def test_online_refuses_private_and_offline(self):
        self.assertIn("_", lookup.online("ip", "8.8.8.8"))                    # TD_INTEL_OFFLINE=1
        with mock.patch.dict(os.environ, {"TD_INTEL_OFFLINE": "0"}):
            self.assertIn("private", lookup.online("ip", "10.1.2.3")["_"])

    def test_sync_refuses_offline(self):
        source = next(s for s in self.sources if s.id == "feodo-c2")
        with self.assertRaises(sync.Offline):
            sync.fetch_source(source, self.home, force=True)

    def test_error_page_never_replaces_mirror(self):
        source = next(s for s in self.sources if s.id == "feodo-c2")
        with self.assertRaises(ValueError):
            sync._check_payload(source, b"<!DOCTYPE html><html>blocked</html>")
        threatfox = next(s for s in self.sources if s.id == "threatfox")
        with self.assertRaises(ValueError):
            sync._check_payload(threatfox, b'{"query_status": "unknown_auth_key"}')

    def test_bundle_round_trip_and_tamper(self):
        archive = sync.bundle(self.home / "b.tar.gz", self.home)
        other = Path(tempfile.mkdtemp(prefix="td-intel-other-"))
        try:
            self.assertEqual(sync.import_bundle(archive, other), len(json.loads(
                tarfile.open(archive).extractfile("MANIFEST.json").read())["files"]))
            self.assertTrue((other / "mirror" / "feodo-c2" / "data").exists())
            archive.write_bytes(archive.read_bytes() + b"x")
            with self.assertRaises(ValueError):
                sync.import_bundle(archive, other)
        finally:
            shutil.rmtree(other, ignore_errors=True)

    def test_import_refuses_unsafe_paths(self):
        evil = self.home / "evil.tar.gz"
        with tarfile.open(evil, "w:gz") as archive:
            data = b"x"
            info = tarfile.TarInfo("../escape")
            info.size = 1
            archive.addfile(info, io.BytesIO(data))
        with self.assertRaises(ValueError):
            sync.import_bundle(evil, self.home)

    def test_zip_slip_refused(self):
        source = next(s for s in self.sources if s.id == "yara-forge-core")
        archive = self.home / "z.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("../../escape.yar", "rule x { condition: true }")
        (self.home / "mirror").mkdir(exist_ok=True)
        with self.assertRaises(ValueError):
            sync._unpack(source, archive, self.home / "mirror" / "out")
        self.assertFalse((self.home.parent / "escape.yar").exists())


class Installing(Lab):
    def setUp(self):
        super().setUp()
        self.so_local = self.home / "so" / "local"
        self.so_default = self.home / "so" / "default"
        default = self.so_default / "salt/zeek/policy/intel"
        default.mkdir(parents=True)
        (default / "intel.dat").write_text("#fields\tindicator\tindicator_type\tmeta.source\tmeta.do_notice\n"
                                           "# EXAMPLES:\n#66.32.119.38\tIntel::ADDR\tTest Address\tT\n")
        (default / "__load__.zeek").write_text("@load frameworks/intel/seen\n@load frameworks/intel/do_notice\n")
        (self.so_local / "salt").mkdir(parents=True)
        self.paths = mock.patch.dict(os.environ, {"TD_SO_LOCAL": str(self.so_local), "TD_SO_DEFAULT": str(self.so_default),
                                                  "TD_BACKUP_ROOT": str(self.home / "backup")})
        self.paths.start()
        self.built()

    def tearDown(self):
        self.paths.stop()
        super().tearDown()

    def test_install_keeps_own_lines_and_columns(self):
        built = self.home / "out" / "zeek" / "intel.dat"
        install.install(built)
        target = self.so_local / "salt/zeek/policy/intel/intel.dat"
        self.assertTrue((target.parent / "__load__.zeek").exists())      # defaults copied first
        with target.open("a") as handle:
            handle.write("9.9.9.9\tIntel::ADDR\tmy own\tF\n")             # an analyst's own line
        install.install(built)
        text = target.read_text()
        self.assertEqual(text.count(install.BEGIN), 1)
        self.assertIn("9.9.9.9\tIntel::ADDR\tmy own\tF", text)
        self.assertNotIn("\n\n", text)
        for line in text.splitlines():
            if not line.startswith("#"):
                self.assertEqual(len(line.split("\t")), 4, line)          # the file's own four columns
        install.revert()
        text = target.read_text()
        self.assertNotIn(install.BEGIN, text)
        self.assertIn("9.9.9.9", text)
        self.assertTrue(list((self.home / "backup" / "intel").glob("intel.dat.*")))

    def test_cli_build_and_lookup(self):
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(cli.main(["build"]), 0)
            self.assertIn("zeek intel", out.getvalue())
        with mock.patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(cli.main(["lookup", "evil-c2.example.net"]), 0)
            self.assertEqual(cli.main(["lookup", "8.8.8.8"]), 3)


if __name__ == "__main__":
    unittest.main()
