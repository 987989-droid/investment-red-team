import unittest
from cli.market_intel import detect_event_tags

class TestSecurityAdvisory(unittest.TestCase):
    def test_security_advisory_positive(self):
        pos_cases = [
            "AI 公司通報密碼學新發現，NSA 促國安系統加速轉向後量子密碼，列出 6 項優先行動",
            "美國國家安全局發布後量子密碼預警",
            "CISA 敦促聯邦機構修補漏洞",
            "聯邦調查局警告勒索軟體攻擊升溫",
            "NSA urges agencies to adopt post-quantum cryptography",
            "CISA issues emergency directive on Ivanti flaw",
            "FBI and CISA warn of ransomware targeting hospitals",
            "Joint advisory from the NSA on quantum risk",
        ]
        for case in pos_cases:
            with self.subTest(case=case):
                tags = detect_event_tags(case)
                self.assertIn("SECURITY_ADVISORY", tags, f"Expected SECURITY_ADVISORY in '{case}'")

    def test_security_advisory_negative(self):
        neg_cases = [
            "美科技巨頭聯手示警量子安全風險 加密貨幣價格重挫",
            "國安局長遭撤換",
            "國安局促成美台合作",
            "專家警告：NSA 監控爭議再起",
            "NSA 預算遭刪減",
            "Morgan Stanley warns of AI bubble",
            "FBI arrests hacker in Taiwan",
            "隔夜美股三大指數走勢分化，道指回落、標普與納指上漲",
        ]
        for case in neg_cases:
            with self.subTest(case=case):
                tags = detect_event_tags(case)
                self.assertNotIn("SECURITY_ADVISORY", tags, f"Unexpected SECURITY_ADVISORY in '{case}'")

if __name__ == '__main__':
    unittest.main()
