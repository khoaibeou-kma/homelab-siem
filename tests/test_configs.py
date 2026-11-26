"""Static examples must be parsable by their target format readers."""

from pathlib import Path
from xml.etree import ElementTree


def test_sysmon_example_has_valid_xml_encoding() -> None:
    path = Path(__file__).resolve().parents[1] / "config/sysmon/sysmonconfig-export.xml"
    root = ElementTree.parse(path).getroot()
    assert root.tag == "Sysmon"
    assert root.find("EventFiltering") is not None
