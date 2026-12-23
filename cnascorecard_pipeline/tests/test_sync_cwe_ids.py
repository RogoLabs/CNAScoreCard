"""
Tests for sync_cwe_ids.py - refreshing the CWE allowlist from MITRE's catalog.
"""
import io
import json
import zipfile
from unittest.mock import MagicMock, patch

import requests
import sync_cwe_ids
from sync_cwe_ids import parse_weakness_ids, write_cwe_ids
from sync_cwe_ids import sync_cwe_ids as run_sync

CATALOG = b"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="4.99">
  <Weaknesses>
    <Weakness ID="79" Name="XSS" Status="Stable"/>
    <Weakness ID="1464" Name="Newer weakness" Status="Incomplete"/>
    <Weakness ID="20" Name="Old one" Status="Deprecated"/>
  </Weaknesses>
  <Categories>
    <Category ID="1211" Name="A category" Status="Draft"/>
  </Categories>
</Weakness_Catalog>
"""


def _zipped(xml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("cwec_v4.99.xml", xml)
    return buf.getvalue()


def test_download_reads_xml_from_zip():
    response = MagicMock(content=_zipped(CATALOG))
    response.raise_for_status.return_value = None
    with patch.object(sync_cwe_ids.requests, "get", return_value=response):
        assert sync_cwe_ids.download_catalog_xml() == CATALOG


def test_parse_weakness_ids_skips_categories():
    assert parse_weakness_ids(CATALOG) == {"79", "1464", "20"}


def test_write_cwe_ids_sorts_numerically(tmp_path):
    path = tmp_path / "cwe_ids.json"
    write_cwe_ids(["1464", "79", "5"], path)
    assert json.loads(path.read_text()) == ["5", "79", "1464"]


def test_sync_adds_new_ids_and_keeps_old_ones(tmp_path):
    path = tmp_path / "cwe_ids.json"
    path.write_text(json.dumps(["5", "79"]))
    # A realistic-size catalog, so it passes the sanity floor
    catalog_ids = {str(i) for i in range(100, 700)} | {"1464"}

    with patch.object(sync_cwe_ids, "download_catalog_xml", return_value=b""), \
         patch.object(sync_cwe_ids, "parse_weakness_ids", return_value=catalog_ids):
        assert run_sync(path) is True

    ids = json.loads(path.read_text())
    assert "1464" in ids and "5" in ids and "79" in ids
    assert ids == sorted(ids, key=int)


def test_sync_keeps_file_on_download_error(tmp_path):
    path = tmp_path / "cwe_ids.json"
    original = json.dumps(["5", "79"])
    path.write_text(original)

    with patch.object(sync_cwe_ids.requests, "get",
                      side_effect=requests.ConnectionError("offline")), \
         patch.object(sync_cwe_ids.time, "sleep"):
        assert run_sync(path) is False

    assert path.read_text() == original


def test_sync_refuses_suspiciously_small_catalog(tmp_path):
    path = tmp_path / "cwe_ids.json"
    original = json.dumps(["5", "79"])
    path.write_text(original)

    with patch.object(sync_cwe_ids, "download_catalog_xml", return_value=CATALOG):
        assert run_sync(path) is False

    assert path.read_text() == original
