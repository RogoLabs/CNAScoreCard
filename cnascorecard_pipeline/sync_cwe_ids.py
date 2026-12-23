"""
sync_cwe_ids.py: Refresh cwe_ids.json from MITRE's latest CWE catalog.

The scorer only accepts CWE IDs in cwe_ids.json, so new weaknesses (for
example CWE-1464) were scored as invalid until the list was edited by hand.
This keeps every Weakness ID in the catalog, deprecated ones included, and
never drops an ID that is already in the file. On any download or parse
error the existing file is left as it is.
"""

import io
import json
import logging
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable
from pathlib import Path

import requests

CWE_CATALOG_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
CWE_IDS_FILE = Path(__file__).parent / "cwe_ids.json"


def parse_weakness_ids(xml_bytes: bytes) -> set[str]:
    """Return the ID of every <Weakness> element in a CWE catalog XML."""
    ids: set[str] = set()
    # MITRE catalog fetched over HTTPS from cwe.mitre.org
    for _, elem in ET.iterparse(io.BytesIO(xml_bytes)):  # noqa: S314
        if elem.tag.rsplit("}", 1)[-1] == "Weakness":
            weakness_id = elem.get("ID")
            if weakness_id and weakness_id.isdigit():
                ids.add(weakness_id)
        elem.clear()
    return ids


def download_catalog_xml(url: str = CWE_CATALOG_URL, retries: int = 2) -> bytes:
    """Download the zipped CWE catalog and return the XML inside it."""
    for attempt in range(retries + 1):
        try:
            response = requests.get(url, timeout=60)
            response.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                xml_names = [n for n in archive.namelist() if n.endswith(".xml")]
                if not xml_names:
                    raise ValueError("No XML file in the CWE catalog archive")
                return archive.read(xml_names[0])
        except (requests.RequestException, zipfile.BadZipFile) as e:
            if attempt < retries:
                wait = 2 ** attempt
                logging.warning(f"CWE catalog download failed ({e}), retrying in {wait}s")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("unreachable")


def write_cwe_ids(ids: Iterable[str], path: Path = CWE_IDS_FILE) -> None:
    """Write IDs in the same compact layout the file already uses."""
    ordered = sorted(set(ids), key=int)
    body = ",".join(f'"{i}"' for i in ordered)
    path.write_text(f"[\n  {body}\n]\n")


def sync_cwe_ids(path: Path = CWE_IDS_FILE) -> bool:
    """Merge the catalog's Weakness IDs into cwe_ids.json. Returns True on success."""
    try:
        existing = set(json.loads(path.read_text())) if path.exists() else set()
        latest = parse_weakness_ids(download_catalog_xml())
        if len(latest) < 500:
            raise ValueError(f"Only {len(latest)} weaknesses parsed; refusing to update")
    except Exception as e:  # keep the current list on any failure
        logging.error(f"CWE list sync failed, keeping existing cwe_ids.json: {e}")
        return False

    added = latest - existing
    if added:
        write_cwe_ids(existing | latest, path)
        logging.info(f"Added {len(added)} CWE IDs: {', '.join(sorted(added, key=int))}")
    else:
        logging.info("cwe_ids.json is already current")
    return True


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    sys.exit(0 if sync_cwe_ids() else 1)
