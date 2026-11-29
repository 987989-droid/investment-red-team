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


if __name__ == "__main__":
    unittest.main()
