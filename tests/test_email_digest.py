import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cli.email_digest import (
    load_cases_from_dir,
    main,
    parse_case_markdown,
    parse_holdings_yaml_light,
    render_digest_html,
    render_digest_text,
)
from cli.quote_fetch import generate_mock_quotes


class EmailDigestTests(unittest.TestCase):
    def test_parse_case_markdown_extracts_score_grade_and_kill_switches(self):
        sample_md = """# [台股紅隊審計] 9999 範例精密光電

- **審計日期**：`2026-11-25`
- **市場類別**：台股（`tw`）
- **目前狀態**：`ACTIVE`
- **紅隊存活分數**：**78.5 / 100**（等級：B）

## 5. 不可妥協的 Kill-Switch
1. **基本面失效**：連續 2 季毛利率跌破 27%
2. **時間失效**：持有滿 4 季新產品占比低於 20%
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "2026-11-25-tw-9999.md"
            p.write_text(sample_md, encoding="utf-8")
            summary = parse_case_markdown(p)

        self.assertEqual(summary.score, 78.5)
        self.assertEqual(summary.grade, "B")
        self.assertEqual(summary.status, "ACTIVE")
        self.assertEqual(len(summary.kill_switches), 2)
        self.assertIn("毛利率跌破 27%", summary.kill_switches[0])

    def test_parse_holdings_yaml_light_skips_placeholders(self):
        sample_yaml = """holdings:
  - id: "POS-001"
    market: "tw"
    ticker: "<TW_TICKER>"
    name: "<placeholder>"
  - id: "POS-002"
    market: "us"
    ticker: "NVDA"
    name: "NVIDIA"
    tier: "satellite"
    target_weight_pct: 6.5
    red_team_grade: "A"
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "holdings.yaml"
            p.write_text(sample_yaml, encoding="utf-8")
            items = parse_holdings_yaml_light(p)

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].ticker, "NVDA")
        self.assertEqual(items[0].target_weight_pct, 6.5)
        self.assertEqual(items[0].red_team_grade, "A")

    def test_dry_run_and_html_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_html = tmp_path / "preview.html"
            rc = main(
                [
                    "--cases-dir",
                    "examples",
                    "--tw",
                    "2330",
                    "--us",
                    "NVDA",
                    "--mock",
                    "--dry-run",
                    "--out-html",
                    str(out_html),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_html.exists())
            content = out_html.read_text(encoding="utf-8")
            self.assertIn("2330.TW", content)
            self.assertIn("9999", content)

    def test_missing_smtp_env_returns_error_code(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            rc = main(["--tw", "2330", "--mock"])
        self.assertEqual(rc, 2)

    def test_load_cases_ignores_templates_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "README.md").write_text("# readme", encoding="utf-8")
            (d / "INDEX.md").write_text("# index", encoding="utf-8")
            (d / "_template.md").write_text("# tpl", encoding="utf-8")
            (d / "2026-11-25-etf-VOO.md").write_text("# VOO Case\n", encoding="utf-8")
            cases = load_cases_from_dir(d)
            self.assertEqual(len(cases), 1)
            self.assertEqual(cases[0].filename, "2026-11-25-etf-VOO.md")

            quotes = generate_mock_quotes([], [], ["VOO"], [])
            txt = render_digest_text(cases, quotes, [], "2026-11-25T00:00:00Z")
            html_out = render_digest_html(cases, quotes, [], "2026-11-25T00:00:00Z")
            self.assertIn("VOO", txt)
            self.assertIn(f"交易日: {quotes[0].trade_date}", txt)
            self.assertIn("VOO", html_out)
            self.assertIn("交易日", html_out)
            self.assertIn(quotes[0].trade_date, html_out)


    def test_stale_price_shows_price_with_warning(self):
        from cli.quote_fetch import QuoteResult

        stale = QuoteResult("etf", "0050.TW", "0050", 104.0, 0.97, "TWD", "2026-11-27",
                            "yahoo-chart", "t", error="最新交易日收盤資料缺漏")
        dead = QuoteResult("tw", "2330.TW", "2330", None, None, "TWD", "N/A",
                           "twse-mis", "t", error="TWSE 當日無成交價")
        text = render_digest_text([], [stale, dead], [], "now")
        self.assertIn("104", text)
        self.assertIn("⚠", text)
        self.assertIn("ERR (TWSE", text)
        page = render_digest_html([], [stale, dead], [], "now")
        self.assertIn("104", page)
        self.assertIn("⚠", page)
        self.assertEqual(page.count(">Error<"), 1)

    def test_extract_field(self):
        from cli.email_digest import _extract_field
        text = "**市場類別**: tw\n**Status**： WATCHING"
        self.assertEqual(_extract_field(text, [r"市場類別", r"Market"]), "tw")
        self.assertEqual(_extract_field(text, [r"Status"]), "WATCHING")
        self.assertIsNone(_extract_field(text, [r"NotFound"]))

    def test_infer_market_from_name(self):
        from cli.email_digest import _infer_market_from_name
        self.assertEqual(_infer_market_from_name("2026-tw-2330.md"), "tw")
        self.assertEqual(_infer_market_from_name("us-nvda.md"), "us")
        self.assertEqual(_infer_market_from_name("etf-0050.md"), "etf")
        self.assertEqual(_infer_market_from_name("crypto-btc.md"), "crypto")
        self.assertEqual(_infer_market_from_name("random-case.md"), "general")

    def test_extract_score(self):
        from cli.email_digest import _extract_score
        self.assertEqual(_extract_score("紅隊存活分數： 85.5 / 100"), 85.5)
        self.assertEqual(_extract_score("**加權總分** | **100%** | **70**"), 70.0)
        self.assertEqual(_extract_score("Survival Score: 90"), 90.0)
        self.assertIsNone(_extract_score("No score here"))

    def test_extract_grade(self):
        from cli.email_digest import _extract_grade
        self.assertEqual(_extract_grade("等級： A", None), "A")
        self.assertEqual(_extract_grade("等級（測試）： **B**", None), "B")
        self.assertEqual(_extract_grade("", 80), "A")
        self.assertEqual(_extract_grade("", 79.9), "B")
        self.assertEqual(_extract_grade("", 65), "B")
        self.assertEqual(_extract_grade("", 64.9), "C")
        self.assertEqual(_extract_grade("", 50), "C")
        self.assertEqual(_extract_grade("", 49.9), "D")
        self.assertEqual(_extract_grade("", None), "TBD")

    def test_extract_kill_switches(self):
        from cli.email_digest import _extract_kill_switches
        lines = [
            "## 5. Kill-Switch",
            "1. **Trigger A**",
            "- **Trigger B**",
            "---",
            "1. Trigger C"
        ]
        self.assertEqual(_extract_kill_switches(lines), ["Trigger A", "Trigger B"])

    def test_grade_badge_style(self):
        from cli.email_digest import _grade_badge_style
        self.assertEqual(_grade_badge_style("A"), ("#065f46", "#d1fae5"))
        self.assertEqual(_grade_badge_style("B"), ("#1e40af", "#dbeafe"))
        self.assertEqual(_grade_badge_style("C"), ("#92400e", "#fef3c7"))
        self.assertEqual(_grade_badge_style("D"), ("#991b1b", "#fee2e2"))
        self.assertEqual(_grade_badge_style("TBD"), ("#334155", "#e2e8f0"))


if __name__ == "__main__":
    unittest.main()
