import json
import unittest

from cli.quote_fetch import (
    generate_mock_quotes,
    normalize_crypto_id,
    normalize_etf_symbol,
    normalize_tw_symbol,
    parse_symbol_list,
    parse_yahoo_chart_payload,
    render_json,
    render_markdown,
    render_table,
)


class QuoteFetchTests(unittest.TestCase):
    def test_symbol_normalization(self):
        self.assertEqual(normalize_tw_symbol("2330"), "2330.TW")
        self.assertEqual(normalize_tw_symbol("6488.TWO"), "6488.TWO")
        self.assertEqual(normalize_etf_symbol("0050"), "0050.TW")
        self.assertEqual(normalize_etf_symbol("voo"), "VOO")
        self.assertEqual(normalize_crypto_id("BTC"), "bitcoin")
        self.assertEqual(normalize_crypto_id("ethereum"), "ethereum")

    def test_parse_symbol_list(self):
        self.assertEqual(parse_symbol_list(["2330, 2454", "2317"]), ["2330", "2454", "2317"])

    def test_parse_yahoo_chart_payload_extracts_exchange_trade_date(self):
        # 2026-11-27 21:00:00 UTC = 1795813200; in America/New_York (-18000s) -> 2026-11-27
        payload = {
            "chart": {
                "result": [
                    {
                        "meta": {
                            "symbol": "NVDA",
                            "shortName": "NVIDIA Corp",
                            "regularMarketPrice": 110.0,
                            "chartPreviousClose": 100.0,
                            "regularMarketTime": 1795813200,
                            "gmtoffset": -18000,
                            "currency": "USD",
                        }
                    }
                ],
                "error": None,
            }
        }
        res = parse_yahoo_chart_payload(payload, market="us", fallback_symbol="NVDA")
        self.assertEqual(res.symbol, "NVDA")
        self.assertEqual(res.price, 110.0)
        self.assertEqual(res.change_pct, 10.0)
        self.assertEqual(res.trade_date, "2026-11-27")
        self.assertIsNone(res.error)

    def test_mock_quotes_and_renderers_include_trade_date(self):
        quotes = generate_mock_quotes(["2330"], ["NVDA"], ["0050", "VOO"], ["btc"])
        self.assertEqual(len(quotes), 5)
        for q in quotes:
            self.assertRegex(q.trade_date, r"^\d{4}-\d{2}-\d{2}$")

        table = render_table(quotes)
        self.assertIn("Trade Date", table)
        self.assertIn(quotes[0].trade_date, table)
        self.assertIn("2330.TW", table)

        md = render_markdown(quotes)
        self.assertIn("| 交易日 |", md)
        self.assertIn(f"| `{quotes[0].trade_date}` |", md)

        raw_json = render_json(quotes)
        parsed = json.loads(raw_json)
        self.assertEqual(len(parsed), 5)
        self.assertEqual(parsed[0]["trade_date"], quotes[0].trade_date)

    def test_g5_range_5d_uses_last_two_valid_daily_closes(self):
        ts = [1795397400 + 86400 * i for i in range(5)]
        closes = [101.0, 102.0, 103.0, 104.0, 105.0]
        payload = {
            "chart": {
                "result": [
                    {
                        "meta": {
                            "symbol": "2330.TW",
                            "regularMarketPrice": 105.0,
                            "chartPreviousClose": 100.0,
                            "regularMarketTime": ts[-1],
                            "gmtoffset": 28800,
                            "currency": "TWD",
                        },
                        "timestamp": ts,
                        "indicators": {"quote": [{"close": closes}]},
                    }
                ]
            }
        }
        res = parse_yahoo_chart_payload(payload, "tw", "2330.TW")
        self.assertEqual(res.price, 105.0)
        self.assertEqual(res.change_pct, 0.96)
        self.assertIsNone(res.error)

    def test_g6_quote_flags_missing_latest_close_instead_of_silent_fallback(self):
        ts = [1795397400 + 86400 * i for i in range(5)]
        payload = {
            "chart": {
                "result": [
                    {
                        "meta": {
                            "symbol": "0050.TW",
                            "regularMarketPrice": 104.0,
                            "chartPreviousClose": 100.0,
                            "regularMarketTime": ts[-2],
                            "gmtoffset": 28800,
                            "currency": "TWD",
                        },
                        "timestamp": ts,
                        "indicators": {"quote": [{"close": [101.0, 102.0, 103.0, 104.0, None]}]},
                    }
                ]
            }
        }
        res = parse_yahoo_chart_payload(payload, "etf", "0050.TW")
        self.assertIsNotNone(res.error)
        self.assertIn("缺", res.error)

    def test_g7_twse_fallback_returns_none_price_when_trade_price_missing(self):
        from unittest import mock
        from cli import quote_fetch as qf

        with mock.patch.object(
            qf, "http_get_json", return_value={"msgArray": [{"z": "-", "y": "100.0", "d": "20261130", "n": "T"}]}
        ):
            res = qf.fetch_twse_fallback("2330.TW", "tw")
        self.assertIsNone(res.price)
        self.assertIsNone(res.change_pct)
        self.assertEqual(res.trade_date, "2026-11-30")
        self.assertIsNotNone(res.error)


    def test_stale_price_is_warning_not_error(self):
        from unittest import mock
        from cli import quote_fetch as qf

        stale = qf.QuoteResult("etf", "0050.TW", "0050", 104.0, 0.97, "TWD", "2026-11-27",
                               "yahoo-chart", "t", error="最新交易日收盤資料缺漏")
        dead = qf.QuoteResult("tw", "2330.TW", "2330", None, None, "TWD", "N/A",
                              "twse-mis", "t", error="TWSE 當日無成交價")
        md = qf.render_markdown([stale, dead])
        self.assertIn("104", md)
        self.assertIn("⚠", md)
        self.assertIn("Error (`TWSE", md)
        self.assertIn("WARN", qf.render_table([stale]))
        self.assertIn("ERR", qf.render_table([dead]))
        with mock.patch.object(qf, "fetch_equity_quote", side_effect=[stale]), \
                mock.patch("sys.stdout"):
            self.assertEqual(qf.main(["--etf", "0050.TW"]), 0)
        with mock.patch.object(qf, "fetch_equity_quote", side_effect=[dead, stale]), \
                mock.patch("sys.stdout"):
            self.assertEqual(qf.main(["--tw", "2330", "--etf", "0050.TW"]), 1)


if __name__ == "__main__":
    unittest.main()
