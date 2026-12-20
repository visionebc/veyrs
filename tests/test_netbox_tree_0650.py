"""0.65.0 -- what survives of it in 0.67.0.

The Browse NetBox tree, `?fields=` and the offset retries were removed in
0.67.0 (the NetBox template from netbox-explorer.py is the only way in, read
by services/netbox_reader: see test_netbox_reader_0670.py). Kept: a mapped
list keeps its names, and update.sh rebuilds images only on equal packages.
"""
from __future__ import annotations

import pathlib

from veyrs.services import cmdb

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEVICE = {"id": 1, "name": "fw1", "tags": [{"name": "dmz"}, {"name": "pci"}]}


def test_an_override_to_a_list_keeps_its_names():
    fields, _ = cmdb.normalize(DEVICE, {"extra.tags": "tags"}, {})
    assert fields["extra"]["tags"] == "dmz, pci"


def test_update_sh_builds_docker_images_only_with_the_same_python_packages():
    sh = (ROOT / "scripts/veyrs-offline-update.sh").read_text()
    assert 'changes the Python packages: $full' in sh
    assert 'is older than $floor' in sh and '$HERE/PATCH_FROM' in sh
    assert "docker build --pull=false --network none" in sh
    setup = (ROOT / "veyrs-setup.sh").read_text()
    assert 'SETUP_IMAGES_READY:-0}" = 1' in setup
