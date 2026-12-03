import re
import unittest
from pathlib import Path

from cli.market_intel import TIER1_PUBLISHERS, TIER2_PUBLISHERS

GAS_PATH = Path(__file__).resolve().parent.parent / "integrations" / "google_apps_script_news_watcher.gs"


def _extract_gas_string_array(text: str, key: str) -> set[str]:
    match = re.search(rf"\b{re.escape(key)}\s*:\s*\[(.*?)\]", text, re.S)
    if not match:
        raise AssertionError(f"Could not find {key} array in {GAS_PATH.name}")
    body = re.sub(r"//[^\n]*", "", match.group(1))
    items = [m[0] or m[1] for m in re.findall(r'"([^"]*)"|\'([^\']*)\'', body)]
    return {item.lower() for item in items}


class GasSourceParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gas_text = GAS_PATH.read_text(encoding="utf-8")

    def test_tier1_sources_match_python(self) -> None:
        gas_tier1 = _extract_gas_string_array(self.gas_text, "TIER1_SOURCES")
        py_tier1 = {p.lower() for p in TIER1_PUBLISHERS}
        self.assertEqual(gas_tier1, py_tier1)

    def test_tier2_sources_match_python(self) -> None:
        gas_tier2 = _extract_gas_string_array(self.gas_text, "TIER2_SOURCES")
        py_tier2 = {p.lower() for p in TIER2_PUBLISHERS}
        self.assertEqual(gas_tier2, py_tier2)


if __name__ == "__main__":
    unittest.main()
