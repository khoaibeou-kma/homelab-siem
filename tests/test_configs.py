"""Static examples must be parsable by their target format readers."""

import fnmatch
import tomllib
from pathlib import Path
from xml.etree import ElementTree

import yaml


def test_sysmon_example_has_valid_xml_encoding() -> None:
    path = Path(__file__).resolve().parents[1] / "config/sysmon/sysmonconfig-export.xml"
    root = ElementTree.parse(path).getroot()
    assert root.tag == "Sysmon"
    assert root.find("EventFiltering") is not None


def test_real_files_feed_the_normalizers() -> None:
    config = Path(__file__).resolve().parents[1] / "config"
    vector = tomllib.loads((config / "vector/vector.toml").read_text(encoding="utf-8"))
    linux = vector["transforms"]["prep_linux_files"]["inputs"]
    assert {"real_auth_files", "real_syslog_files"} <= set(linux)
    beat = yaml.safe_load((config / "winlogbeat/winlogbeat.yml").read_text(encoding="utf-8"))
    output = beat["output.file"]
    assert output["path"].endswith("/data/logs/windows")
    globs = vector["sources"]["windows_files"]["include"]
    for suffix in ("", ".1"):
        name = f"/var/log/real/windows/{output['filename']}{suffix}"
        assert any(fnmatch.fnmatchcase(name, pattern) for pattern in globs)
    assert "windows_files" in vector["transforms"]["windows_norm"]["inputs"]
