import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cli.market_intel import (
    classify_publisher_tier,
    classify_technical_regime,
    compute_rsi,
    compute_sma,
    compute_technical_from_yahoo_chart,
    detect_event_tags,
    determine_overall_regime,
    generate_mock_intel,
    main,
    parse_google_news_rss,
    render_context_markdown,
)


class MarketIntelTests(unittest.TestCase):
    def test_sma_and_rsi_calculation(self):
        vals = [float(i) for i in range(1, 25)]
        self.assertEqual(compute_sma(vals, 5), 22.0)
        self.assertIsNone(compute_sma(vals, 30))
        rsi = compute_rsi(vals, 14)
        self.assertEqual(rsi, 100.0)

    def test_source_only_publisher_tier_matching(self):
        self.assertEqual(classify_publisher_tier("Reuters"), "TIER_1")
        self.assertEqual(classify_publisher_tier("經濟日報"), "TIER_2")
        self.assertIsNone(classify_publisher_tier("Random Rumor Blog"))
        # Whole-word check prevents substring false positives on short publisher names
        self.assertIsNone(classify_publisher_tier("ACNA Corp Blog"))
        self.assertIsNone(classify_publisher_tier(""))

    def test_whole_word_keyword_matching_avoids_substring_false_positives(self):
        # Must NOT match "war" in software/forward/hardware or "ban" in bank/banner
        benign_headline = "Bank launches forward-looking software and hardware awards banner"
        self.assertEqual(detect_event_tags(benign_headline), [])

        # Must match actual whole-word shock terms
        shock_headline = "CEO resigns abruptly amid export ban and trade war fears"
        tags = detect_event_tags(shock_headline)
        self.assertIn("TYPE_A_GOVERNANCE", tags)
        self.assertIn("TYPE_B_FUNDAMENTAL_SHOCK", tags)
        self.assertIn("TYPE_C_MACRO_TARIFF", tags)

    def test_parse_google_news_rss_enforces_3day_limit_and_source_only(self):
        ref_now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Chipmaker CEO returns after 11 days, shares surge - Reuters</title>
    <link>https://example.com/reuters-fresh</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Reuters</source>
  </item>
  <item>
    <title>Old news from 5 days ago about CEO resigning - Reuters</title>
    <link>https://example.com/reuters-stale</link>
    <pubDate>Mon, 23 Nov 2026 08:00:00 GMT</pubDate>
    <source>Reuters</source>
  </item>
  <item>
    <title>According to Reuters, chipmaker faces ban - RandomBlog</title>
    <link>https://example.com/spoofed-title</link>
    <pubDate>Fri, 27 Nov 2026 09:00:00 GMT</pubDate>
    <source>RandomBlog</source>
  </item>
  <item>
    <title>Bank builds new software platform - Bloomberg</title>
    <link>https://example.com/benign-bloomberg</link>
    <pubDate>Fri, 27 Nov 2026 10:00:00 GMT</pubDate>
    <source>Bloomberg</source>
  </item>
</channel></rss>"""
        items = parse_google_news_rss(sample_xml, query="NVDA", max_age_days=3, now_utc=ref_now)
        # Only fresh Reuters & fresh Bloomberg pass; 5-day-old item and title-spoofed RandomBlog are dropped
        self.assertEqual(len(items), 2)
        sources = {it.source for it in items}
        self.assertEqual(sources, {"Reuters", "Bloomberg"})

        by_source = {it.source: it for it in items}
        self.assertIn("REVERSAL_CATALYST", by_source["Reuters"].event_tags)
        # "Bank" and "software" must NOT trigger "ban" or "war"
        self.assertEqual(by_source["Bloomberg"].event_tags, [])

    def test_technical_snapshot_records_exchange_trade_date(self):
        # 2026-11-27 05:30:00 UTC = 1795757400; Taipei (+28800s) -> 2026-11-27
        payload = {
            "chart": {
                "result": [
                    {
                        "meta": {"symbol": "2330.TW", "shortName": "TSMC", "currency": "TWD", "gmtoffset": 28800},
                        "timestamp": [1795671000, 1795757400],
                        "indicators": {
                            "quote": [
                                {
                                    "open": [2100.0, 2150.0],
                                    "high": [2160.0, 2190.0],
                                    "close": [2145.0, 2180.0],
                                    "volume": [30000000, 32000000],
                                }
                            ]
                        },
                    }
                ]
            }
        }
        snap = compute_technical_from_yahoo_chart(payload, market="tw", fallback_symbol="2330.TW")
        self.assertEqual(snap.trade_date, "2026-11-27")
        self.assertEqual(snap.close, 2180.0)

    def test_event_shock_regime_caps_fundamentals_and_no_action_directives(self):
        technicals, news = generate_mock_intel(["2330"], ["NVDA"], ["VOO"])
        regime, weights, _ = determine_overall_regime(technicals, news)
        self.assertEqual(regime, "EVENT_SHOCK")
        self.assertEqual(weights["fundamentals_claude"], 15)

        md = render_context_markdown(technicals, news, "2026-11-28T00:00:00Z")
        self.assertIn("| 交易日 |", md)
        self.assertIn("不輸出買賣行動指令", md)
        self.assertNotIn("唯一明確的行動指令", md)
        self.assertNotIn("右側確認・分批試單", md)

    def test_technical_regime_classification(self):
        regime, _ = classify_technical_regime(
            close=100.0, change_1d=8.5, change_5d=4.0,
            ma20=95.0, ma60=98.0, drawdown_20d=-4.0, vol_ratio=2.1, gap_pct=5.2,
        )
        self.assertEqual(regime, "EVENT_REVERSAL_BREAKOUT")

    def test_cli_mock_generates_markdown_and_json_with_trade_date(self):
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "00_context.md"
            json_path = Path(tmp) / "00_context.json"
            rc = main([
                "--tw", "2330", "--us", "NVDA", "--etf", "VOO",
                "--mock", "--out-md", str(md_path), "--out-json", str(json_path),
            ])
            self.assertEqual(rc, 0)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["regime"], "EVENT_SHOCK")
            for item in data["technicals"]:
                self.assertRegex(item["trade_date"], r"^\d{4}-\d{2}-\d{2}$")


if __name__ == "__main__":
    unittest.main()
