import contextlib
import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from cli import rsi_jvg_runner as runner


def http_error(code, message="", quota_id="", delay=""):
    details = []
    if quota_id:
        details.append({"violations": [{"quotaId": quota_id}]})
    if delay:
        details.append({"retryDelay": delay})
    body = json.dumps({"error": {"status": "RESOURCE_EXHAUSTED", "message": message, "details": details}})
    return urllib.error.HTTPError("https://example.test", code, "x", {}, io.BytesIO(body.encode()))


PER_MINUTE = "GenerateRequestsPerMinutePerProjectPerModel-FreeTier"
PER_DAY = "GenerateRequestsPerDayPerProjectPerModel-FreeTier"


class GeminiQuota(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"RSI_FAST_TEST": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, script, models=("m1",)):
        c = runner.PublicGeminiClient(api_key="dummy", models=list(models))
        c._discovered = []
        c.calls, c.waits = [], []

        def call(model, *_args):
            c.calls.append(model)
            step = script.pop(0)
            if isinstance(step, Exception):
                raise step
            return step, runner.UsageStat(model, 1, 1, 2)

        c._call_model = call
        c._pace = lambda: None
        c._sleep = c.waits.append
        return c

    def test_per_minute_limit_waits_as_told_then_recovers(self):
        c = self.client([http_error(429, quota_id=PER_MINUTE, delay="42s"), {"ok": 1}])
        self.assertEqual(c.generate_json("s", "u")[0], {"ok": 1})
        self.assertGreaterEqual(c.waits[0], 42)

    def test_daily_quota_stops_without_waiting(self):
        c = self.client([http_error(429, quota_id=PER_DAY)])
        with self.assertRaises(runner.GeminiUnavailable) as ctx:
            c.generate_json("s", "u")
        self.assertEqual((ctx.exception.kind, c.waits), ("daily_quota", []))
        self.assertIn(PER_DAY, str(ctx.exception))

    def test_pinned_model_is_never_swapped(self):
        c = self.client([{"a": 1}, http_error(503), {"a": 2}], models=("m1", "m2"))
        c.generate_json("s", "u")
        c.generate_json("s", "u")
        self.assertEqual(c.calls, ["m1", "m1", "m1"])

    def test_gives_up_after_max_wait(self):
        c = self.client([http_error(503) for _ in range(50)])
        c.max_wait_seconds = 0
        with self.assertRaises(runner.GeminiUnavailable) as ctx:
            c.generate_json("s", "u")
        self.assertEqual(ctx.exception.kind, "server")

    def test_billing_and_message_is_not_leaked(self):
        kind, _, detail = runner._classify_http_error(
            429, json.dumps({"error": {"message": "prepayment credits are depleted project 12345"}}))
        self.assertEqual(kind, "billing")
        self.assertNotIn("12345", detail)

    def test_formula_score_never_promotes_in_single_mode(self):
        c = self.client([])

        def always_down(*_args, **_kwargs):
            raise runner.GeminiUnavailable("daily_quota", "m1 HTTP 429")

        c.generate_json = always_down
        packet = {
            "current_registry": {"schema_version": 1, "version": "v000", "roles": {}},
            "verifier": {"defects": [{"tag": "ai_echo_chamber", "count": 2, "severity": "medium"}]},
            "training_cases": [], "outcome_entries": [],
        }
        res = runner.run_public_evolution(packet, max_rounds=2, gemini=c, auto_promote=True)
        self.assertEqual(res["to_version"], "v000")

    def test_spending_cap_and_no_quota_stop_without_waiting_and_log_gemini_prefix(self):
        c_bill = self.client([http_error(429, message="Your project 987654321 has exceeded its monthly spending cap")])
        stderr_bill = io.StringIO()
        with contextlib.redirect_stderr(stderr_bill):
            with self.assertRaises(runner.GeminiUnavailable) as ctx_bill:
                c_bill.generate_json("s", "u")
        self.assertEqual((ctx_bill.exception.kind, c_bill.waits), ("billing", []))
        self.assertTrue(c_bill.error_logs[0].startswith("[gemini] m1: billing"))
        self.assertIn("[gemini] m1: billing", stderr_bill.getvalue())
        self.assertNotIn("987654321", stderr_bill.getvalue())
        self.assertNotIn("987654321", c_bill.error_logs[0])
        self.assertNotIn("987654321", str(ctx_bill.exception))

        c_zero = self.client([http_error(429, message="Quota exceeded for limit: 0 on model m1")])
        stderr_zero = io.StringIO()
        with contextlib.redirect_stderr(stderr_zero):
            with self.assertRaises(runner.GeminiUnavailable) as ctx_zero:
                c_zero.generate_json("s", "u")
        self.assertEqual((ctx_zero.exception.kind, c_zero.waits), ("no_quota", []))
        self.assertTrue(c_zero.error_logs[0].startswith("[gemini] m1: no_quota"))
        self.assertIn("[gemini] m1: no_quota", stderr_zero.getvalue())

    def test_formula_reject_reason_includes_gemini_error_and_logs(self):
        c = self.client([http_error(429, quota_id=PER_DAY) for _ in range(10)])
        packet = {
            "current_registry": {"schema_version": 1, "version": "v000", "roles": {}},
            "verifier": {"defects": [{"tag": "ai_echo_chamber", "count": 2, "severity": "medium"}]},
            "training_cases": [],
            "outcome_entries": [],
        }
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            res = runner.run_public_evolution(packet, max_rounds=1, gemini=c, auto_promote=True)
        self.assertFalse(res["promoted"])
        self.assertEqual(res["to_version"], "v000")
        self.assertTrue(res["comparisons"])
        comp = res["comparisons"][0]
        self.assertEqual(comp["judge_model"], "deterministic-mock")
        self.assertFalse(comp["promoted_eligible"])
        self.assertTrue(any("評分模型失敗，公式打分不得進版" in r for r in comp["reject_reasons"]))
        self.assertTrue(any(PER_DAY in r for r in comp["reject_reasons"]))
        self.assertGreaterEqual(len(res["gemini_error_logs"]), 2)
        self.assertTrue(all(line.startswith("[gemini] m1: daily_quota") for line in res["gemini_error_logs"]))


if __name__ == "__main__":
    unittest.main()
