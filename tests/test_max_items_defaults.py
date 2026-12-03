import inspect
import unittest
from datetime import datetime, timezone

from cli.market_intel import (
    DEFAULT_MAX_NEWS,
    build_arg_parser,
    fetch_trusted_news,
    parse_google_news_rss,
)


class TestMaxItemsDefaults(unittest.TestCase):
    def test_default_max_news_constant(self):
        self.assertEqual(DEFAULT_MAX_NEWS, 4)

    def test_parse_google_news_rss_signature(self):
        sig = inspect.signature(parse_google_news_rss)
        self.assertEqual(sig.parameters["max_items"].default, DEFAULT_MAX_NEWS)

    def test_fetch_trusted_news_signature(self):
        sig = inspect.signature(fetch_trusted_news)
        self.assertEqual(sig.parameters["max_items"].default, DEFAULT_MAX_NEWS)

    def test_cli_parser_default(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--tw", "2330"])
        self.assertEqual(args.max_news, DEFAULT_MAX_NEWS)

    def test_parse_google_news_rss_behavior(self):
        now = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        now_str = now.strftime("%a, %d %b %Y %H:%M:%S GMT")

        items = ""
        for i in range(8):
            items += f"""
            <item>
                <title>Test News {i}</title>
                <link>http://example.com/{i}</link>
                <pubDate>{now_str}</pubDate>
                <source>Reuters</source>
            </item>
            """

        xml_content = f"""<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0">
            <channel>
                <title>Test RSS</title>
                {items}
            </channel>
        </rss>
        """

        result = parse_google_news_rss(xml_text=xml_content, query="test", now_utc=now)
        self.assertEqual(len(result), 4)


if __name__ == "__main__":
    unittest.main()
