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

    def test_g11_quote_and_option_pages_are_filtered_out(self):
        ref_now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>AAPL Dec 2026 307.500 call (AAPL261202C00307500) stock price, news, quote and history - Yahoo Finance</title>
    <link>https://example.com/aapl-call</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
  <item>
    <title>Some fake option XYZ123456P12345678 - Yahoo Finance</title>
    <link>https://example.com/xyz-put</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
  <item>
    <title>Stock price, news, quote and history for AAPL - Yahoo Finance</title>
    <link>https://example.com/aapl-quote</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
  <item>
    <title>Interactive stock chart for AAPL - Yahoo Finance</title>
    <link>https://example.com/aapl-chart</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
  <item>
    <title>Genuine Apple news without quote words - Yahoo Finance</title>
    <link>https://example.com/aapl-news</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
</channel></rss>"""
        items = parse_google_news_rss(sample_xml, query="AAPL", max_age_days=3, now_utc=ref_now)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "Genuine Apple news without quote words - Yahoo Finance")

    def test_g11_genuine_news_with_quote_words_are_kept(self):
        ref_now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Earnings call: AAPL options look good as call and put volume increases - Yahoo Finance</title>
    <link>https://example.com/aapl-genuine-1</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
  <item>
    <title>AAPL stock price surges after interactive event - Yahoo Finance</title>
    <link>https://example.com/aapl-genuine-2</link>
    <pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>
    <source>Yahoo Finance</source>
  </item>
</channel></rss>"""
        items = parse_google_news_rss(sample_xml, query="AAPL", max_age_days=3, now_utc=ref_now)
        self.assertEqual(len(items), 2)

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

    def test_g1_g2_neutral_returns_and_bare_titles_do_not_switch_regime(self):
        ref_now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        neutral_titles = [
            "Nvidia returns $10 billion to shareholders",
            "Tariff refund returns to focus",
            "ETF returns beat the market",
            "Nvidia CEO says AI demand remains strong",
            "台積電董事長出席頒獎典禮",
            "台積電營收回歸成長軌道",
            "CFO discusses margin outlook at conference",
            "執行長看好明年半導體景氣",
        ]
        for title in neutral_titles:
            xml = (
                "<rss><channel><item>"
                f"<title>{title} - Reuters</title>"
                "<link>https://example.com/x</link>"
                "<pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate>"
                "<source>Reuters</source>"
                "</item></channel></rss>"
            )
            items = parse_google_news_rss(xml, "q", now_utc=ref_now)
            regime, _, _ = determine_overall_regime([], items)
            self.assertEqual(regime, "NORMAL", f"Unexpected regime {regime} for: {title}")

    def test_g1_g2_g3_explicit_event_phrases_and_inflections_match(self):
        self.assertIn("REVERSAL_CATALYST", detect_event_tags("Former founder returns as CEO after board vote"))
        self.assertIn("REVERSAL_CATALYST", detect_event_tags("US lifts export-control ban on chip sales"))
        self.assertIn("REVERSAL_CATALYST", detect_event_tags("美方宣布對部分 AI 晶片解禁"))
        self.assertIn("TYPE_A_GOVERNANCE", detect_event_tags("公司董事長遭撤換引發市場震盪"))
        self.assertIn("TYPE_A_GOVERNANCE", detect_event_tags("Board suspends CFO amid accounting review"))
        for headline in [
            "US weighs export-control rules",
            "SEC investigating chipmaker",
            "Company recalls 2 million units",
            "公司遭檢調搜索約談",
            "Regulator probes antitrust violations",
        ]:
            tags = detect_event_tags(headline)
            self.assertIn("TYPE_B_FUNDAMENTAL_SHOCK", tags, f"Missing shock tag for: {headline}")

    def test_g4_sort_before_truncate_keeps_tier1_events(self):
        ref_now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        rows = [(f"market note {i}", "CNBC") for i in range(4)] + [("CEO resigns abruptly", "Reuters")]
        xml = "<rss><channel>" + "".join(
            f"<item><title>{t}</title><link>x</link><pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate><source>{s}</source></item>"
            for t, s in rows
        ) + "</channel></rss>"
        got = parse_google_news_rss(xml, "q", max_items=4, now_utc=ref_now)
        self.assertEqual(len(got), 4)
        self.assertEqual(got[0].tier, "TIER_1")
        self.assertIn("TYPE_A_GOVERNANCE", got[0].event_tags)

    def test_g6_missing_latest_close_adds_explicit_warning_in_signals_and_table(self):
        ts = [1795397400 + 86400 * i for i in range(5)]
        payload = {
            "chart": {
                "result": [
                    {
                        "meta": {"symbol": "0050.TW", "shortName": "0050", "currency": "TWD", "gmtoffset": 28800},
                        "timestamp": ts,
                        "indicators": {
                            "quote": [
                                {
                                    "open": [101.0, 102.0, 103.0, 104.0, None],
                                    "high": [101.0, 102.0, 103.0, 104.0, None],
                                    "close": [101.0, 102.0, 103.0, 104.0, None],
                                    "volume": [1000, 1000, 1000, 1000, None],
                                }
                            ]
                        },
                    }
                ]
            }
        }
        snap = compute_technical_from_yahoo_chart(payload, "etf", "0050.TW")
        self.assertTrue(any("缺" in s for s in snap.signals))
        md = render_context_markdown([snap], [], "2026-11-29T00:00:00Z")
        self.assertIn("缺", md)

    def test_g8_public_rubric_and_dashboard_contain_no_action_directives(self):
        repo_root = Path(__file__).resolve().parent.parent
        rubric = (repo_root / "framework" / "SCORING_RUBRIC.md").read_text(encoding="utf-8")
        for forbidden in ("行動指令", "試單", "分批建倉", "禁止建倉", "直接淘汰"):
            self.assertNotIn(forbidden, rubric)
        dash = (repo_root / "dashboard" / "index.html").read_text(encoding="utf-8")
        for forbidden in ("行動指令", "試單", "分批建倉", "禁止建倉", "最終建議行動"):
            self.assertNotIn(forbidden, dash)

    def test_g2b_quit_retire_and_zh_departure_verbs_require_role(self):
        for headline in (
            "Micron CFO quit after audit dispute",
            "Startup CEO quits abruptly",
            "CTO is quitting amid restructuring",
            "TSMC chairman to retire next year",
            "Intel CEO retires after 30 years",
            "Founder retired as chairman",
            "Board announces CEO retirement plan",
            "聯發科董事長宣布退休",
            "鴻海總經理交棒",
            "公司財務長突然離職",
            "獨立董事辭任引發關注",
        ):
            tags = detect_event_tags(headline)
            self.assertIn("TYPE_A_GOVERNANCE", tags, f"Missing TYPE_A_GOVERNANCE for: {headline}")

        # Benign non-executive retirement / turnover or bare role must stay empty
        for benign in (
            "Nvidia CEO says AI demand remains strong",
            "台積電董事長出席頒獎典禮",
            "勞工退休金提撥制度調整",
            "科技業員工離職率創新低",
        ):
            self.assertNotIn("TYPE_A_GOVERNANCE", detect_event_tags(benign), f"False positive for: {benign}")

    def test_g3b_zh_survey_and_search_engine_not_shock_while_enforcement_hits(self):
        for benign in (
            "調查顯示半導體景氣回溫",
            "最新市場調查看好 AI 伺服器需求",
            "公司公布年度問卷調查結果",
            "搜索引擎市占率變化",
            "新版 AI 搜索廣告帶動營收",
        ):
            tags = detect_event_tags(benign)
            self.assertNotIn("TYPE_B_FUNDAMENTAL_SHOCK", tags, f"False shock for: {benign}")

        for shock in (
            "公司遭調查引發股價波動",
            "主管機關展開調查",
            "調查局搜索公司",
            "公司遭檢調搜索約談",
            "金管會介入調查財報異常",
            "歐盟啟動反壟斷調查",
        ):
            tags = detect_event_tags(shock)
            self.assertIn("TYPE_B_FUNDAMENTAL_SHOCK", tags, f"Missed shock for: {shock}")

    def test_g2c_role_verb_gap_allows_punctuation_numbers_and_12_zh_chars_in_clause(self):
        for headline in (
            "Intel CFO, 61, retires",
            "Apple COO (59) to retire",
            "TSMC chairman, aged 70, retiring",
            "Chief Financial Officer Jane Doe, 58, plans to retire",
            "Samsung CEO — 63 — quits",
            "董事長預計於明年股東會後正式退休",
            "財務長因個人生涯規劃決定離職",
            "總經理將在年底前正式交棒",
        ):
            self.assertIn("TYPE_A_GOVERNANCE", detect_event_tags(headline), f"Missing TYPE_A_GOVERNANCE for: {headline}")

        for benign in (
            "CFO, 52, discusses margin outlook",
            "董事長出席活動，員工退休金制度調整",
            "執行長表示；公司員工離職率下降",
            "總經理看好明年需求。勞工退休金新制上路",
        ):
            self.assertNotIn("TYPE_A_GOVERNANCE", detect_event_tags(benign), f"False positive for: {benign}")

    def test_g3c_zh_probe_and_raid_whitelist_structures_only(self):
        for benign in (
            "美國消費者信心調查下滑",
            "企業景氣調查顯示樂觀",
            "受調查企業多數計畫加薪",
            "接受市場調查的投資人多數樂觀",
            "配合調查的廠商中多數樂觀",
            "滿意度調查出爐",
            "研究機構調查指出需求強勁",
            "歐盟統計局調查顯示通膨降溫",
            "搜索業者百度營收成長",
            "搜索巨頭擴大AI投資",
            "搜索功能升級",
        ):
            self.assertNotIn("TYPE_B_FUNDAMENTAL_SHOCK", detect_event_tags(benign), f"False shock for: {benign}")

        for shock in (
            # (a) fixed compounds
            "法院核發搜索票",
            "美國商務部啟動反傾銷調查",
            "美方展開301調查",
            # (b) enforcement / regulatory agency as subject
            "公司遭地檢署調查",
            "警方昨天搜索工廠",
            "SEC正調查特斯拉",
            "公平會調查",
            "檢調兵分多路搜索",
            "金管會對該公司展開調查",
            "檢調赴總部搜索",
            "歐盟執委會對蘋果展開調查",
            # (c) passive 遭／被, or launch verbs + 調查
            "總經理辦公室被搜索",
            "被美國商務部調查",
            "公司遭到檢調大舉搜索",
            "商務部立案調查進口晶片",
            "發動調查",
        ):
            self.assertIn("TYPE_B_FUNDAMENTAL_SHOCK", detect_event_tags(shock), f"Missed shock for: {shock}")

    def test_g3c_zh_rules_use_no_lookaround_exclusion_lists(self):
        import cli.market_intel as mi

        for pat in mi.SHOCK_PATTERNS["TYPE_B_FUNDAMENTAL_SHOCK"]:
            if "調查" in pat.pattern or "搜索" in pat.pattern:
                for lookaround in ("(?!", "(?<!", "(?<="):
                    self.assertNotIn(lookaround, pat.pattern, f"Lookaround exclusion list in: {pat.pattern}")


    def test_g3d_survey_noun_use_and_full_agency_names(self):
        for benign in (
            "商務部調查顯示零售銷售回溫",
            "主管機關調查顯示保險滲透率上升",
            "該公司被調查機構評為最佳雇主",
            "研究機構展開調查，訪問五百家企業",
            "被搜索次數最多的關鍵字是AI",
            "金管會調查報告指出數位帳戶成長",
            "被調查者多數看好下半年",
        ):
            self.assertNotIn("TYPE_B_FUNDAMENTAL_SHOCK", detect_event_tags(benign), f"False shock for: {benign}")

        for shock in (
            "公司遭美國聯邦貿易委員會調查",
            "被新加坡金融管理局調查",
            "美國政府對該公司展開調查",
            "檢方調查發現資金流向不明",
            "公司遭調查引發股價波動",
            "董事長住處遭搜索的消息曝光",
        ):
            self.assertIn("TYPE_B_FUNDAMENTAL_SHOCK", detect_event_tags(shock), f"Missed shock for: {shock}")

    def test_parse_rss_datetime(self):
        from cli.market_intel import parse_rss_datetime
        
        self.assertIsNone(parse_rss_datetime(""))
        self.assertIsNone(parse_rss_datetime("invalid format"))
        
        dt1 = parse_rss_datetime("Fri, 27 Nov 2026 08:00:00 GMT")
        self.assertEqual(dt1, datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(dt1.tzinfo, timezone.utc)
        
        dt2 = parse_rss_datetime("2026-11-27T08:00:00Z")
        self.assertEqual(dt2, datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(dt2.tzinfo, timezone.utc)

        dt3 = parse_rss_datetime("Fri, 27 Nov 2026 08:00:00")
        self.assertEqual(dt3, datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(dt3.tzinfo, timezone.utc)

        dt4 = parse_rss_datetime("2026-11-27T08:00:00")
        self.assertEqual(dt4, datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(dt4.tzinfo, timezone.utc)

    @unittest.mock.patch("urllib.request.urlopen")
    def test_fetch_trusted_news(self, mock_urlopen):
        from cli.market_intel import fetch_trusted_news
        mock_resp = unittest.mock.MagicMock()
        mock_resp.read.return_value = b'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Apple CEO resigns - Reuters</title><link>http://link</link><pubDate>Fri, 27 Nov 2026 08:00:00 GMT</pubDate><source>Reuters</source></item></channel></rss>'
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp
        
        # Patch utc_now in market_intel to ensure the 3-day window includes 2026-11-27
        with unittest.mock.patch("cli.market_intel.utc_now") as mock_utc_now:
            mock_utc_now.return_value = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
            news_en = fetch_trusted_news("AAPL", lang="en")
            
        self.assertEqual(len(news_en), 1)
        self.assertEqual(news_en[0].title, "Apple CEO resigns - Reuters")
        self.assertEqual(news_en[0].tier, "TIER_1")
        req_en = mock_urlopen.call_args_list[0][0][0]
        self.assertIn("hl=en-US", req_en.full_url)
        self.assertIn("gl=US", req_en.full_url)

        with unittest.mock.patch("cli.market_intel.utc_now") as mock_utc_now:
            mock_utc_now.return_value = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
            news_zh = fetch_trusted_news("2330", lang="zh-TW")
            
        self.assertEqual(len(news_zh), 1)
        req_zh = mock_urlopen.call_args_list[1][0][0]
        self.assertIn("hl=zh-TW", req_zh.full_url)
        self.assertIn("gl=TW", req_zh.full_url)

    @unittest.mock.patch("urllib.request.urlopen")
    def test_fetch_technical_snapshot(self, mock_urlopen):
        from cli.market_intel import fetch_technical_snapshot
        mock_resp = unittest.mock.MagicMock()
        mock_resp.read.return_value = b'{"chart": {"result": [{"meta": {"symbol": "AAPL", "regularMarketPrice": 150.0}, "timestamp": [1795813200], "indicators": {"quote": [{"close": [150.0]}]}}]}}'
        mock_resp.__enter__.return_value = mock_resp
        mock_urlopen.return_value = mock_resp
        
        snap = fetch_technical_snapshot("AAPL", "us")
        self.assertEqual(snap.symbol, "AAPL")
        self.assertEqual(snap.close, 150.0)


if __name__ == "__main__":
    unittest.main()
