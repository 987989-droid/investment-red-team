import unittest
import re
from cli.market_intel import SHOCK_PATTERNS

class TestZhReversal(unittest.TestCase):
    def setUp(self):
        self.patterns = SHOCK_PATTERNS["REVERSAL_CATALYST"]

    def _matches(self, text):
        return any(p.search(text) for p in self.patterns)

    def test_reversal_positive(self):
        cases = [
            "美方宣布禁令撤銷，華為恢復採購",
            "對俄制裁已全面解除",
            "部分晶片出口管制將放寬",
            "美國取消對中國的關稅",
            "白宮暫緩加徵關稅",
            "蘋果與司法部的訴訟達成和解",
            "檢方對該公司董事長的指控遭撤銷",
            "商務部終止對台反傾銷調查",
            "FTC撤回對微軟的訴訟",
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertTrue(self._matches(case))

    def test_reversal_negative(self):
        cases = [
            "禁令仍未解除",
            "關稅暫不取消",
            "禁令導致訂單取消",
            "歐盟對高通反壟斷調查結案，處以罰款",
            "公司調查後終止合約",
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertFalse(self._matches(case))

if __name__ == '__main__':
    unittest.main()
