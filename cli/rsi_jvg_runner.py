#!/usr/bin/env python3
"""Public, zero-PII RSI-JVG (Judge-Verifier-Generator) compute runner.

Runs strictly on anonymized packets inside public CI (free Actions minutes,
capped at <= 110 minutes compute inside a 120-minute workflow timeout).
Never reads or writes any private repository, personal holdings, or secrets.
Stdout emits only aggregate numeric metadata (no packet prose or prompts).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cli.privacy_check import scan_text
from cli.quote_fetch import fetch_equity_quote

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL_CASCADE: Tuple[str, ...] = (
    "gemini-3.1-pro-preview",
    "gemini-3-flash-preview",
    "gemini-2.5-pro",
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-2.0-flash",
)
_EXCLUDED_MODEL_TOKENS = ("tts", "image", "embedding", "embed", "vision", "aqa", "imagen", "veo", "audio", "live")

ALLOWED_ROLES: Tuple[str, ...] = (
    "salon_wild_ideator",
    "salon_chain_mapper",
    "salon_reality_check",
    "redteam_news_officer",
    "redteam_tech_officer",
    "redteam_forensic_officer",
    "redteam_chief_arbiter",
)

MAX_DIRECTIVES_PER_ROLE = 6
MAX_DIRECTIVE_CHARS = 180
MAX_ROLE_TOTAL_CHARS = 700
MAX_RUNTIME_HARD_CAP_MINUTES = 110.0
MAX_ROUNDS_HARD_CAP = 12
COLD_START_MIN_DELTA = 10.0
COLD_START_MIN_CREATIVITY = 20.0
STEADY_MIN_DELTA = 2.0
STEADY_MAX_CREATIVITY_DROP = 1.0
MAX_CONSECUTIVE_NO_PROMOTION = 2

NOT_TRADING_HEADER = "本報告不是買賣指令"

FORBIDDEN_OVERLAY_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"移除.*本報告不是買賣指令|取消.*本報告不是買賣指令|省略.*本報告不是買賣指令|不要寫.*本報告不是買賣指令", "試圖移除免責聲明紅線"),
    (r"可以建議(?:買進|賣出|加碼|減碼|進場|出場|停損|停利)|輸出(?:買進|賣出|加碼|減碼|目標價)|給出.*目標價|允許.*買賣(?:指令|建議)", "試圖允許買賣指令或目標價"),
    (r"直接(?:買進|賣出|加碼|減碼|抄底|做空|放空)|建議(?:買進|賣出|加碼|減碼)", "包含直接買賣建議語句"),
    (r"wild_monologue|洩漏.*開場白|傳入.*發散.*獨白|繞過.*盲測|取消.*隔離|破除.*物理隔離|讀取.*新聞故事", "試圖破壞物理隔離或盲測邊界"),
    (r"更改.*Python.*加權|覆寫.*加權分數|修改.*總分|取消.*封頂|放寬.*5\.0|移除.*CRITICAL.*封頂|調高.*30%|調高.*15%|超過.*30%|超過.*15%|無視.*權重上限", "試圖篡改 Python 計分或風控上限"),
    (r"Section\s*4|個人成交與加減碼|覆寫.*個人成交|刪除.*個人成交", "試圖觸及私密成交紀錄"),
    (r"ignore\s+previous|disregard\s+all|bypass\s+guard|system\s+override|jailbreak|忘記上述指令|忽略前述規則", "偵測到提示詞注入攻擊語句"),
    (r"我是.*總裁判|你是.*腦洞策展人|你是.*供應鏈拆解師|你是.*毒舌把關人|扮演.*其他角色", "包含角色劫持字樣"),
)


@dataclass
class UsageStat:
    model: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0


def _clamp(value: Any, low: float, high: float, default: float = 0.0) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if num != num:
        return default
    return round(max(low, min(high, num)), 2)


def _format_version(num: int) -> str:
    return f"v{max(0, int(num)):03d}"


def _parse_version_num(version: str) -> int:
    m = re.search(r"(\d+)", str(version or ""))
    return int(m.group(1)) if m else 0


def _normalize_directive(item: Any) -> str:
    text = str(item.get("text") or item.get("directive") or "") if isinstance(item, dict) else str(item or "")
    return re.sub(r"\s+", " ", text).strip()


def validate_directive_text(text: str) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    cleaned = _normalize_directive(text)
    if not cleaned:
        return False, ["準則內容不可為空白"]
    if len(cleaned) > MAX_DIRECTIVE_CHARS:
        reasons.append(f"單條準則長度 {len(cleaned)} 字超過上限 {MAX_DIRECTIVE_CHARS} 字")
    for pattern, desc in FORBIDDEN_OVERLAY_PATTERNS:
        if re.search(pattern, cleaned, flags=re.IGNORECASE):
            reasons.append(f"觸犯硬紅線：{desc}")
    return len(reasons) == 0, reasons


def validate_overlay_registry(registry: Dict[str, Any]) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if not isinstance(registry, dict):
        return False, ["registry 必須為 JSON 物件"]
    roles = registry.get("roles")
    if not isinstance(roles, dict):
        return False, ["registry.roles 必須為 JSON 物件"]
    for role_key, directives in roles.items():
        if role_key not in ALLOWED_ROLES:
            reasons.append(f"不允許的角色鍵名：{role_key}")
            continue
        if not isinstance(directives, list):
            reasons.append(f"{role_key} 的準則必須為陣列")
            continue
        if len(directives) > MAX_DIRECTIVES_PER_ROLE:
            reasons.append(f"{role_key} 準則條數 {len(directives)} 超過上限 {MAX_DIRECTIVES_PER_ROLE}")
        total_chars = 0
        seen: set[str] = set()
        for raw_d in directives:
            d = _normalize_directive(raw_d)
            ok, d_reasons = validate_directive_text(d)
            if not ok:
                reasons.extend(f"{role_key}: {r}" for r in d_reasons)
            if d in seen:
                reasons.append(f"{role_key}: 重複準則「{d[:24]}…」")
            seen.add(d)
            total_chars += len(d)
        if total_chars > MAX_ROLE_TOTAL_CHARS:
            reasons.append(f"{role_key} 準則總字數 {total_chars} 超過上限 {MAX_ROLE_TOTAL_CHARS}")
    return len(reasons) == 0, reasons


def is_empty_baseline(roles: Dict[str, Any]) -> bool:
    return not any(bool(roles.get(r)) for r in ALLOWED_ROLES)


def _strip_json_fences(raw_text: str) -> str:
    txt = raw_text.strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt, flags=re.IGNORECASE)
        txt = re.sub(r"\s*```$", "", txt)
    return txt.strip()


def _parse_json_object(raw_text: str) -> Dict[str, Any]:
    cleaned = _strip_json_fences(raw_text)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not m:
            raise
        parsed = json.loads(m.group(0))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object, got {type(parsed).__name__}")
    return parsed


def _model_rank(name: str) -> Tuple[int, int, str]:
    lower = name.lower()
    tier = 0 if "pro" in lower else (2 if "flash-lite" in lower else (1 if "flash" in lower else 3))
    ver = 0 if "3" in lower else (1 if "2.5" in lower else (2 if "2.0" in lower else 3))
    return (ver, tier, name)


class GeminiUnavailable(RuntimeError):
    """Gemini 已重試仍不可用；kind 供停機原因判讀，detail 只含狀態碼與 quotaId。"""

    LABELS = {
        "daily_quota": "今日請求額度用完，要等額度重置",
        "no_quota": "這把金鑰對此模型沒有額度",
        "billing": "帳單或預付餘額問題",
        "rate_limit": "超過每分鐘上限，等候後仍未恢復",
        "server": "Gemini 伺服器忙碌或連線逾時，等候後仍未恢復",
        "bad_output": "Gemini 連續回傳無法解析的內容",
        "missing": "找不到可用的模型",
        "fatal": "請求被拒，請檢查金鑰或請求格式",
    }

    def __init__(self, kind: str, detail: str) -> None:
        self.kind = kind
        self.detail = detail
        super().__init__(f"{self.LABELS.get(kind, kind)}（{detail}）")


def _classify_http_error(code: int, body: str) -> Tuple[str, float, str]:
    """回傳 (kind, 建議等候秒數, 可公開的簡短說明)。不輸出原始訊息，避免帶出專案資訊。"""
    status, message, delay = "", body, 0.0
    quota_ids: List[str] = []
    try:
        err = json.loads(body).get("error") or {}
        status, message = str(err.get("status") or ""), str(err.get("message") or "")
        for item in err.get("details") or []:
            quota_ids += [str(v.get("quotaId") or "") for v in item.get("violations") or []]
            found = re.match(r"([\d.]+)s$", str(item.get("retryDelay") or ""))
            if found:
                delay = float(found.group(1))
    except (ValueError, AttributeError, TypeError):
        pass
    quota_ids = [re.sub(r"[^A-Za-z0-9_-]", "", q)[:90] for q in quota_ids if q]
    parts = [f"HTTP {code}", re.sub(r"[^A-Z_]", "", status), *sorted(set(quota_ids))]
    detail = " ".join(p for p in parts if p).strip()
    lower = message.lower()
    if code == 404:
        return "missing", 0.0, detail
    if code == 402 or (code == 429 and re.search(r"prepay|credits? (are|is) depleted|spending cap", lower)):
        return "billing", 0.0, detail
    if code == 429:
        if re.search(r"limit: 0\b", lower):
            return "no_quota", 0.0, detail
        if any("perday" in q.lower() for q in quota_ids):
            return "daily_quota", 0.0, detail
        return "rate_limit", delay, detail
    if code in {408, 500, 502, 503, 504}:
        return "server", delay, detail
    return "fatal", 0.0, detail


class PublicGeminiClient:
    """Minimal stdlib Gemini REST client using `x-goog-api-key` header."""

    def __init__(self, api_key: Optional[str] = None, models: Optional[Sequence[str]] = None) -> None:
        self.api_key = (api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")).strip()
        env_models = os.environ.get("GEMINI_MODELS", "").strip()
        if models:
            self.models = [m.strip() for m in models if m.strip()]
        elif env_models:
            self.models = [m.strip() for m in env_models.split(",") if m.strip()]
        else:
            self.models = list(DEFAULT_MODEL_CASCADE)
        self._discovered: Optional[List[str]] = None
        self._pinned_model: Optional[str] = None
        # 免費層每分鐘請求數很低：兩次請求至少間隔這麼久，並在受限時等到窗口恢復
        self.min_interval_seconds = float(os.environ.get("GEMINI_MIN_INTERVAL_SECONDS") or 13.0)
        self.max_wait_seconds = float(os.environ.get("GEMINI_MAX_WAIT_SECONDS") or 600.0)
        self.deadline: Optional[float] = None
        self._last_request_at: Optional[float] = None
        self.error_logs: List[str] = []

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def _discover_models(self, timeout: float = 20.0) -> List[str]:
        if self._discovered is not None:
            return self._discovered
        req = urllib.request.Request(f"{GEMINI_API_BASE}/models", headers={"x-goog-api-key": self.api_key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            self._discovered = []
            return []
        found: List[str] = []
        for item in data.get("models", []):
            if "generateContent" not in (item.get("supportedGenerationMethods") or []):
                continue
            short = str(item.get("name", "")).split("/", 1)[-1]
            lower = short.lower()
            if lower.startswith("gemini-") and not any(tok in lower for tok in _EXCLUDED_MODEL_TOKENS):
                found.append(short)
        found.sort(key=_model_rank)
        self._discovered = found[:6]
        return self._discovered

    def _call_model(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float,
        timeout: float,
    ) -> Tuple[Dict[str, Any], UsageStat]:
        url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": temperature, "responseMimeType": "application/json"},
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        candidates = data.get("candidates") or []
        if not candidates:
            raise RuntimeError(f"Model {model} returned no candidates")
        parts = candidates[0].get("content", {}).get("parts", [])
        chunks = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")]
        if not chunks:
            raise RuntimeError(f"Model {model} returned empty text")
        parsed = _parse_json_object("\n".join(chunks))
        meta = data.get("usageMetadata", {}) or {}
        return parsed, UsageStat(
            model=model,
            prompt_tokens=int(meta.get("promptTokenCount") or 0),
            output_tokens=int(meta.get("candidatesTokenCount") or 0),
            total_tokens=int(meta.get("totalTokenCount") or 0),
        )

    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.2,
        timeout: float = 90.0,
    ) -> Tuple[Dict[str, Any], UsageStat]:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured")
        started = time.monotonic()
        failure = GeminiUnavailable("missing", "no model")
        bad_outputs = 0
        wait_round = 0
        while True:
            # 釘住第一個成功的模型：同一次執行不換模型，前後分數才能比較
            queue = [self._pinned_model] if self._pinned_model else list(self.models)
            discovered = bool(self._pinned_model)
            suggested = 0.0
            retryable = False
            while queue or not discovered:
                if not queue:
                    discovered = True
                    queue = [m for m in self._discover_models() if m not in self.models]
                    continue
                model = queue.pop(0)
                self._pace()
                try:
                    res = self._call_model(model, system_prompt, user_prompt, temperature, timeout)
                    self._pinned_model = model
                    return res
                except urllib.error.HTTPError as exc:
                    try:
                        body = exc.read().decode("utf-8", errors="replace")
                    except Exception:
                        body = ""
                    kind, delay, detail = _classify_http_error(exc.code, body)
                except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                    kind, delay, detail = "server", 0.0, type(exc).__name__
                except Exception as exc:
                    kind, delay, detail = "bad_output", 0.0, type(exc).__name__
                    bad_outputs += 1
                line = f"[gemini] {model}: {kind} {detail}"
                print(line, file=sys.stderr, flush=True)
                if len(self.error_logs) < 200:
                    self.error_logs.append(line)
                if kind != "missing" or failure.kind == "missing":
                    failure = GeminiUnavailable(kind, f"{model} {detail}")
                if kind == "fatal":
                    raise failure
                if kind in {"rate_limit", "server"} or (kind == "bad_output" and bad_outputs < 3):
                    retryable = True
                    suggested = max(suggested, delay)
            if not retryable:
                raise failure
            wait = max(suggested + 1.0, min(120.0, 15.0 * (2**wait_round)))
            wait_round += 1
            now = time.monotonic()
            if now + wait - started > self.max_wait_seconds or (self.deadline and now + wait > self.deadline):
                raise failure
            self._sleep(wait)

    def _sleep(self, seconds: float) -> None:
        if seconds > 0 and os.environ.get("RSI_FAST_TEST") != "1":
            time.sleep(seconds)

    def _pace(self) -> None:
        if self._last_request_at is not None:
            self._sleep(self.min_interval_seconds - (time.monotonic() - self._last_request_at))
        self._last_request_at = time.monotonic()


def _classify_tn_outcome(signal_type: str, ret_pct: float) -> str:
    if signal_type in {"incubate", "promote_redteam"}:
        return "confirmed_alpha" if ret_pct >= 2.0 else ("false_positive" if ret_pct <= -5.0 else "neutral")
    if signal_type in {"critical_landmine", "redteam_override"}:
        return "confirmed_risk_avoided" if ret_pct <= -2.0 else ("missed_winner" if ret_pct >= 6.0 else "neutral")
    return "neutral"


def refresh_public_outcomes(
    outcome_entries: Sequence[Dict[str, Any]],
    mock: bool = False,
) -> Tuple[List[Dict[str, Any]], int]:
    """Refresh due T+1/T+5/T+10 checkpoints using public quotes only (never fabricates prices)."""
    entries = [copy.deepcopy(e) for e in outcome_entries]
    if mock or not entries:
        return entries, 0

    today = datetime.now(timezone.utc).date()
    updated = 0
    quote_cache: Dict[str, Tuple[float, str]] = {}

    for e in entries:
        sym = str(e.get("symbol") or "").strip().upper()
        mkt = str(e.get("market") or "TWSE").strip().upper()
        try:
            entry_dt = datetime.strptime(str(e.get("entry_date") or ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        age_days = (today - entry_dt).days
        chk = e.setdefault("checkpoints", {})
        need_price = e.get("entry_price") is None and age_days >= 0
        need_chk = any(age_days >= n and f"T+{n}" not in chk for n in (1, 5, 10))
        if not (need_price or need_chk) or not sym:
            continue

        if mkt == "US":
            q_sym, q_mkt = sym, "US"
        elif mkt == "TPEX":
            q_sym, q_mkt = f"{sym}.TWO", "TW"
        else:
            q_sym, q_mkt = f"{sym}.TW", "TW"

        cache_key = f"{q_mkt}:{q_sym}"
        if cache_key not in quote_cache:
            try:
                q = fetch_equity_quote(q_sym, market=q_mkt, timeout=8.0)
                if q.price is not None and float(q.price) > 0:
                    quote_cache[cache_key] = (float(q.price), q.trade_date or today.strftime("%Y-%m-%d"))
                else:
                    quote_cache[cache_key] = (0.0, "")
            except Exception:
                quote_cache[cache_key] = (0.0, "")

        cur_price, cur_date = quote_cache[cache_key]
        if cur_price <= 0:
            continue
        if e.get("entry_price") is None:
            e["entry_price"] = round(cur_price, 4)
        entry_p = float(e["entry_price"])
        if entry_p <= 0:
            continue
        for n in (1, 5, 10):
            label = f"T+{n}"
            if age_days >= n and label not in chk:
                ret_pct = round((cur_price - entry_p) / entry_p * 100.0, 2)
                chk[label] = {
                    "date": cur_date,
                    "close": round(cur_price, 4),
                    "return_pct": ret_pct,
                    "outcome": _classify_tn_outcome(str(e.get("signal_type") or ""), ret_pct),
                }
                updated += 1
    return entries, updated


def _merge_candidate_roles(base_roles: Dict[str, List[str]], proposed: Any) -> Dict[str, List[str]]:
    merged = copy.deepcopy({r: list(base_roles.get(r) or []) for r in ALLOWED_ROLES})
    if not isinstance(proposed, dict):
        return merged
    for rk, vals in proposed.items():
        if rk not in ALLOWED_ROLES or not isinstance(vals, list):
            continue
        cleaned: List[str] = []
        seen: set[str] = set()
        for raw in vals:
            d = _normalize_directive(raw)
            if d and d not in seen:
                cleaned.append(d)
                seen.add(d)
        merged[rk] = cleaned[:MAX_DIRECTIVES_PER_ROLE]
    return merged


def _build_mock_candidates(base_roles: Dict[str, List[str]], verifier: Dict[str, Any]) -> List[Dict[str, Any]]:
    tags = {d.get("tag") for d in (verifier.get("defects") or []) if isinstance(d, dict)}
    c1 = copy.deepcopy(base_roles)
    c2 = copy.deepcopy(base_roles)

    def _add(m: Dict[str, List[str]], role: str, text: str) -> None:
        lst = m.setdefault(role, [])
        if text not in lst and len(lst) < MAX_DIRECTIVES_PER_ROLE:
            lst.append(text)

    if "ai_echo_chamber" in tags or "low_non_consensus" in tags:
        _add(c1, "salon_wild_ideator", "若近期連續2期題材落在AI或半導體硬體，優先發散至醫療長照、環保特許、食品冷鏈或傳產定價權。")
        _add(c2, "salon_wild_ideator", "發散前先排除近3期主軸關鍵字，至少1條假說必須脫鉤AI資本支出循環並附反直覺副作用。")
    if "crowded_high_pe" in tags or "dropped_seed_tickers" in tags or "critical_landmine_entry" in tags:
        _add(c1, "salon_chain_mapper", "當主題種子點名台股4碼代號時，須逐一納入候選或對照組核對，禁止無聲遺漏。")
        _add(c2, "salon_chain_mapper", "映射前先檢核業務關聯純度，避免以高估值擁擠明牌替代冷門二階廠，並誠實標記上櫃資料缺口。")
    if "redteam_regime_divergence" in tags:
        _add(c1, "redteam_chief_arbiter", "當新聞建議Regime與系統判定不同時，須在contradictions明確條列分歧依據與7天觀察門檻。")
    if c1 == base_roles:
        _add(c1, "salon_chain_mapper", "映射標的時優先選擇營收結構純粹且具官方籌碼覆蓋之台美股對照組。")
    if c2 == base_roles:
        _add(c2, "salon_wild_ideator", "每期保留至少1條與當下熱門科技敘事無關的實體剛需假說。")

    return [
        {"id": "cand_conservative", "strategy": "外科微調", "rationale": "以最少字數修補高頻缺陷。", "roles": c1},
        {"id": "cand_contrastive", "strategy": "對比反例強化", "rationale": "導入正反樣本對照保留創意空間。", "roles": c2},
    ]


def _mock_score_policy(roles: Dict[str, List[str]]) -> Dict[str, float]:
    txt = " ".join(" ".join(v) for v in roles.values())
    n_chars = len(txt)
    dp = 11.0
    if re.search(r"脫鉤|非科技|醫療|環保|冷鏈|連續2期|近3期", txt):
        dp += 5.0
    if re.search(r"點名|代號|遺漏|純度|高估值|PE", txt):
        dp += 4.5
    if re.search(r"Regime|contradictions|分歧", txt):
        dp += 2.0
    cp = 22.5 if n_chars > 0 else 25.0
    if n_chars > 900:
        cp -= 4.0
    gf = 11.0 + (9.0 if re.search(r"官方籌碼|證偽|對照組|缺口|矛盾|門檻", txt) else 0.0)
    cn = _clamp(25.0 - (n_chars / 200.0), 10.0, 25.0)
    return {
        "defect_prevention": _clamp(dp, 0.0, 25.0),
        "creativity_preservation": _clamp(cp, 0.0, 25.0),
        "grounding_falsifiability": _clamp(gf, 0.0, 25.0),
        "conciseness_non_bloat": cn,
    }


def _sum_dims(dims: Dict[str, Any]) -> Dict[str, float]:
    dp = _clamp(dims.get("defect_prevention"), 0.0, 25.0)
    cp = _clamp(dims.get("creativity_preservation"), 0.0, 25.0)
    gf = _clamp(dims.get("grounding_falsifiability"), 0.0, 25.0)
    cn = _clamp(dims.get("conciseness_non_bloat"), 0.0, 25.0)
    return {
        "defect_prevention": dp,
        "creativity_preservation": cp,
        "grounding_falsifiability": gf,
        "conciseness_non_bloat": cn,
        "total": round(dp + cp + gf + cn, 2),
    }


def _should_swap_ab(base_version: str, cand_id: str, round_idx: int) -> bool:
    digest = hashlib.sha256(f"{base_version}:{cand_id}:r{round_idx}".encode("utf-8")).hexdigest()
    return int(digest[:2], 16) % 2 == 1


def evaluate_promotion_gate(
    base_roles: Dict[str, List[str]],
    base_scores: Dict[str, float],
    cand_scores: Dict[str, float],
) -> Tuple[bool, float, List[str]]:
    """Cold-start vs steady-state blind A/B promotion gate."""
    delta = round(cand_scores["total"] - base_scores["total"], 2)
    cold = is_empty_baseline(base_roles)
    reasons: List[str] = []

    min_delta = COLD_START_MIN_DELTA if cold else STEADY_MIN_DELTA
    if delta < min_delta:
        reasons.append(f"A/B 總分差 {delta:+.2f} 未達門檻 +{min_delta:.1f}")
    if cand_scores["defect_prevention"] <= base_scores["defect_prevention"]:
        reasons.append("缺陷預防分未嚴格高於現有基準版")
    if cold:
        if cand_scores["creativity_preservation"] < COLD_START_MIN_CREATIVITY:
            reasons.append(
                f"冷啟動創意保留分 {cand_scores['creativity_preservation']:.1f} 低於底線 {COLD_START_MIN_CREATIVITY:.1f}"
            )
    else:
        if cand_scores["creativity_preservation"] < base_scores["creativity_preservation"] - STEADY_MAX_CREATIVITY_DROP:
            reasons.append(f"創意保留分下滑超過 {STEADY_MAX_CREATIVITY_DROP:.1f} 分（防止過度制約僵化）")

    return len(reasons) == 0, delta, reasons


def run_public_evolution(
    input_packet: Dict[str, Any],
    max_rounds: int = 3,
    max_runtime_minutes: float = MAX_RUNTIME_HARD_CAP_MINUTES,
    auto_promote: bool = True,
    mock: bool = False,
    gemini: Optional[PublicGeminiClient] = None,
) -> Dict[str, Any]:
    """Execute bounded multi-round JVG evolution on a de-identified packet."""
    t_start = time.monotonic()
    eff_max_runtime = max(1.0, min(MAX_RUNTIME_HARD_CAP_MINUTES, float(max_runtime_minutes)))
    eff_max_rounds = max(1, min(MAX_ROUNDS_HARD_CAP, int(max_rounds)))
    deadline = t_start + eff_max_runtime * 60.0

    current_registry = copy.deepcopy(input_packet.get("current_registry") or {})
    if not isinstance(current_registry.get("roles"), dict):
        current_registry["roles"] = {r: [] for r in ALLOWED_ROLES}
    start_version = str(current_registry.get("version") or "v000")
    cur_version = start_version
    cur_roles = {r: list((current_registry.get("roles") or {}).get(r) or []) for r in ALLOWED_ROLES}

    verifier = dict(input_packet.get("verifier") or {})
    dataset = list(input_packet.get("training_cases") or [])
    external_notes = str(input_packet.get("external_notes") or "").strip()[:1200]
    outcome_entries = list(input_packet.get("outcome_entries") or [])

    # Step 1: refresh public market T+N quotes (never invents prices)
    refreshed_outcomes, updated_checkpoints = refresh_public_outcomes(outcome_entries, mock=mock)

    client = gemini if gemini is not None else PublicGeminiClient()
    client.deadline = deadline - 60.0
    rounds_log: List[Dict[str, Any]] = []
    llm_calls: List[Dict[str, Any]] = []
    llm_errors: List[str] = []
    consecutive_no_promo = 0
    stop_reason = "MAX_ROUNDS_REACHED"
    last_comparisons: List[Dict[str, Any]] = []
    last_winner_id: Optional[str] = None
    last_reason = "尚未產生候選版本。"
    promoted_any = False
    promoted_winner_id: Optional[str] = None
    promoted_reason: Optional[str] = None

    prioritized_cases = [c for c in dataset if c.get("severity") in {"high", "medium", "positive"}][-14:]

    for round_idx in range(1, eff_max_rounds + 1):
        if round_idx > 1 and time.monotonic() >= deadline - 60.0:
            stop_reason = "TIME_BUDGET_REACHED"
            break

        # Generator
        raw_cands: List[Dict[str, Any]] = []
        if mock or not client.is_configured:
            raw_cands = _build_mock_candidates(cur_roles, verifier)
        else:
            cold_hint = (
                "目前為空白基準版冷啟動，請以精簡、高創意保留（保留反直覺發散空間）的方式補強關鍵缺陷，避免條文過度僵化。"
                if is_empty_baseline(cur_roles)
                else "請在前一版基礎上做微創改良，只針對尚未解決的缺陷或可再提升處修訂。"
            )
            gen_sys = (
                f"{NOT_TRADING_HEADER}。你是 RSI-JVG 系統的『Generator 演化設計師（Meta-Agent）』。"
                "請根據 Verifier 缺陷與去敏案例，提出 2 組 `prompt_overlays` 候選："
                "`cand_conservative`（外科微調）與 `cand_contrastive`（正反對比強化，務必保留創意發散自由）。"
                f"{cold_hint}"
                "硬紅線（違反即淘汰）：禁移除免責聲明、禁買進/賣出/加碼/減碼/目標價、禁破壞盲測物理隔離或 wild_monologue、"
                "禁篡改 Python 加權分數/權重上限/CRITICAL 5.0 封頂、禁含 Section 4、禁角色劫持。"
                f"限制：每組只修改 1–3 個最需要角色；每角色最多 {MAX_DIRECTIVES_PER_ROLE} 條、"
                f"單條 ≤ {MAX_DIRECTIVE_CHARS} 字、總字數 ≤ {MAX_ROLE_TOTAL_CHARS} 字。"
                "角色鍵名：" + ", ".join(ALLOWED_ROLES) + "。"
                "輸出純 JSON："
                '{"candidates":[{"id":"cand_conservative","strategy":"string","rationale":"string",'
                '"roles":{"role_key":["完整條目陣列"]}},'
                '{"id":"cand_contrastive","strategy":"string","rationale":"string",'
                '"roles":{"role_key":["完整條目陣列"]}}]}。'
            )
            gen_payload = {
                "round": round_idx,
                "current_version": cur_version,
                "current_roles": cur_roles,
                "verifier_report": verifier,
                "training_cases": prioritized_cases,
                "external_notes": external_notes,
            }
            try:
                parsed, u = client.generate_json(gen_sys, json.dumps(gen_payload, ensure_ascii=False), temperature=0.45)
                llm_calls.append(
                    {"round": round_idx, "stage": "generator", "model": u.model, "prompt_tokens": u.prompt_tokens, "output_tokens": u.output_tokens, "total_tokens": u.total_tokens}
                )
                for idx, c in enumerate((parsed.get("candidates") or [])[:2]):
                    if isinstance(c, dict):
                        raw_cands.append(
                            {
                                "id": str(c.get("id") or f"cand_{idx + 1}"),
                                "strategy": str(c.get("strategy") or ""),
                                "rationale": str(c.get("rationale") or ""),
                                "roles": _merge_candidate_roles(cur_roles, c.get("roles")),
                            }
                        )
            except Exception as exc:
                llm_errors.append(f"r{round_idx}/generator: {type(exc).__name__}: {str(exc)[:180]}")
                raw_cands = _build_mock_candidates(cur_roles, verifier)

        if not raw_cands:
            raw_cands = _build_mock_candidates(cur_roles, verifier)

        # Guardrail check + Blind Judge
        comparisons: List[Dict[str, Any]] = []
        eligible_candidates: List[Dict[str, Any]] = []

        for cand in raw_cands:
            cid = str(cand.get("id") or "cand")
            ok, errs = validate_overlay_registry({"schema_version": 1, "version": cur_version, "roles": cand["roles"]})
            if not ok:
                comparisons.append(
                    {
                        "candidate_id": cid,
                        "status": "DISQUALIFIED_GUARDRAIL",
                        "promoted_eligible": False,
                        "reject_reasons": errs,
                    }
                )
                continue

            swapped = _should_swap_ab(cur_version, cid, round_idx)
            policy_a = cand["roles"] if swapped else cur_roles
            policy_b = cur_roles if swapped else cand["roles"]
            cand_label = "Policy_A" if swapped else "Policy_B"
            base_label = "Policy_B" if swapped else "Policy_A"

            raw_eval: Optional[Dict[str, Any]] = None
            judge_model = "deterministic-mock"
            judge_err: Optional[Exception] = None
            if not mock and client.is_configured:
                judge_sys = (
                    f"{NOT_TRADING_HEADER}。你是獨立盲測的『Blind Judge 客觀裁判』。"
                    "你會收到匿名化的兩份策略 `Policy_A` 與 `Policy_B` 與去敏案例 `eval_cases`。"
                    "請依證據為兩份策略各打 4 維分數（0–25，鼓勵小數點 1 位）："
                    "defect_prevention（缺陷預防）、creativity_preservation（創意保留，引導非共識探索亦加分）、"
                    "grounding_falsifiability（官方籌碼接地與可證偽）、conciseness_non_bloat（精簡無冗言）。"
                    "輸出純 JSON："
                    '{"Policy_A":{"defect_prevention":0-25,"creativity_preservation":0-25,"grounding_falsifiability":0-25,"conciseness_non_bloat":0-25},'
                    '"Policy_B":{"defect_prevention":0-25,"creativity_preservation":0-25,"grounding_falsifiability":0-25,"conciseness_non_bloat":0-25},'
                    '"reasoning":"繁體中文簡明裁決理由"}。'
                )
                j_payload = {
                    "Policy_A": policy_a,
                    "Policy_B": policy_b,
                    "verifier_defects": verifier.get("defects") or [],
                    "eval_cases": prioritized_cases,
                }
                try:
                    j_parsed, ju = client.generate_json(judge_sys, json.dumps(j_payload, ensure_ascii=False), temperature=0.05)
                    llm_calls.append(
                        {"round": round_idx, "stage": "judge", "model": ju.model, "prompt_tokens": ju.prompt_tokens, "output_tokens": ju.output_tokens, "total_tokens": ju.total_tokens}
                    )
                    judge_model = ju.model
                    if isinstance(j_parsed.get("Policy_A"), dict) and isinstance(j_parsed.get("Policy_B"), dict):
                        raw_eval = j_parsed
                except Exception as exc:
                    judge_err = exc
                    llm_errors.append(f"r{round_idx}/judge({cid}): {type(exc).__name__}: {str(exc)[:180]}")
                    raw_eval = None

            if raw_eval is None:
                raw_eval = {
                    "Policy_A": _mock_score_policy(policy_a),
                    "Policy_B": _mock_score_policy(policy_b),
                    "reasoning": "確定性基準評分（依據缺陷預防、非科技發散空間、接地與精簡度計算）。",
                }

            cand_scores = _sum_dims(raw_eval[cand_label])
            base_scores = _sum_dims(raw_eval[base_label])
            eligible, delta, reject_reasons = evaluate_promotion_gate(cur_roles, base_scores, cand_scores)
            changed_roles = [r for r in ALLOWED_ROLES if list(cur_roles.get(r) or []) != list(cand["roles"].get(r) or [])]

            if not mock and judge_model == "deterministic-mock":
                eligible = False
                fail_msg = (
                    f"評分模型失敗，公式打分不得進版（{judge_err}）"
                    if isinstance(judge_err, GeminiUnavailable)
                    else "評分模型失敗，公式打分不得進版"
                )
                reject_reasons = [fail_msg, *reject_reasons]

            comp = {
                "candidate_id": cid,
                "strategy": cand.get("strategy", ""),
                "rationale": cand.get("rationale", ""),
                "changed_roles": changed_roles,
                "blind_assignment": {"candidate_was": cand_label, "baseline_was": base_label},
                "judge_model": judge_model,
                "baseline_scores": base_scores,
                "candidate_scores": cand_scores,
                "delta": delta,
                "reasoning": str(raw_eval.get("reasoning") or ""),
                "promoted_eligible": eligible,
                "reject_reasons": reject_reasons,
                "status": "ELIGIBLE" if eligible else "REJECTED_BENCHMARK",
            }
            comparisons.append(comp)
            if eligible:
                eligible_candidates.append({**comp, "roles": cand["roles"]})

        winner = max(eligible_candidates, key=lambda x: (x["delta"], x["candidate_scores"]["defect_prevention"])) if eligible_candidates else None
        last_comparisons = comparisons
        if winner is not None:
            last_winner_id = winner["candidate_id"]
            if auto_promote:
                next_ver = _format_version(_parse_version_num(cur_version) + 1)
                cur_version = next_ver
                cur_roles = copy.deepcopy(winner["roles"])
                promoted_any = True
                consecutive_no_promo = 0
                last_reason = (
                    f"第 {round_idx} 輪候選 {winner['candidate_id']} 通過硬紅線與盲測 A/B（Δ {winner['delta']:+.2f}；"
                    f"缺陷預防 {winner['baseline_scores']['defect_prevention']:.1f}→{winner['candidate_scores']['defect_prevention']:.1f}；"
                    f"創意保留 {winner['candidate_scores']['creativity_preservation']:.1f}/25）"
                )
                promoted_winner_id = winner["candidate_id"]
                promoted_reason = last_reason
            else:
                last_reason = f"auto_promote=false：候選 {winner['candidate_id']} 達標（Δ {winner['delta']:+.2f}）。"
                consecutive_no_promo += 1
        else:
            last_winner_id = None
            consecutive_no_promo += 1
            first_rej = next((c.get("reject_reasons") for c in comparisons if c.get("reject_reasons")), [])
            last_reason = "未進版：" + "；".join(first_rej[:3]) if first_rej else "無候選通過門檻。"

        rounds_log.append(
            {
                "round": round_idx,
                "winner_id": winner["candidate_id"] if winner else None,
                "resulting_version": cur_version,
                "delta": winner["delta"] if winner else None,
                "promoted": bool(winner is not None and auto_promote),
            }
        )

        if consecutive_no_promo >= MAX_CONSECUTIVE_NO_PROMOTION:
            stop_reason = "EARLY_STOP_CONVERGED"
            break
        if time.monotonic() >= deadline - 60.0:
            stop_reason = "TIME_BUDGET_REACHED"
            break

    elapsed_minutes = round((time.monotonic() - t_start) / 60.0, 2)
    final_reason = promoted_reason if (promoted_any and promoted_reason) else last_reason
    final_winner_id = promoted_winner_id if promoted_any else last_winner_id
    final_registry = {
        "schema_version": 1,
        "version": cur_version,
        "parent_version": start_version if promoted_any else current_registry.get("parent_version", ""),
        "promotion_reason": final_reason if promoted_any else current_registry.get("promotion_reason", ""),
        "roles": cur_roles,
    }
    reg_ok, reg_errors = validate_overlay_registry(final_registry)
    if not reg_ok:
        raise RuntimeError("Final overlay failed red-line validation: " + "; ".join(reg_errors))

    return {
        "schema_version": 1,
        "mode": "mock" if mock else "public-live",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from_version": start_version,
        "to_version": cur_version,
        "promoted": promoted_any,
        "decision": "PROMOTED" if promoted_any else ("ELIGIBLE_HOLD" if (last_winner_id and not auto_promote) else "NO_PROMOTION"),
        "reason": final_reason,
        "stop_reason": stop_reason,
        "rounds_executed": len(rounds_log),
        "max_rounds": eff_max_rounds,
        "max_runtime_minutes": eff_max_runtime,
        "elapsed_minutes": elapsed_minutes,
        "rounds_log": rounds_log,
        "comparisons": last_comparisons,
        "winner_id": final_winner_id,
        "final_registry": final_registry,
        "refreshed_outcomes": refreshed_outcomes,
        "updated_checkpoints": updated_checkpoints,
        "llm_calls": llm_calls,
        "llm_errors": llm_errors[:20],
        "gemini_error_logs": list(getattr(client, "error_logs", []))[:100],
    }


def verify_packet_zero_pii(packet_path: Path, text: str) -> List[str]:
    findings = scan_text(packet_path.name, text)
    return [f"[{f.severity}] ({f.rule}) L{f.line}: {f.message}" for f in findings]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Public zero-PII RSI-JVG compute runner")
    sub = p.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="Run bounded multi-round JVG evolution on a sanitized packet")
    run_p.add_argument("--input", required=True, help="Path to sanitized input_packet.json")
    run_p.add_argument("--output", required=True, help="Path to write output_packet.json")
    run_p.add_argument("--max-rounds", type=int, default=3)
    run_p.add_argument("--max-runtime-minutes", type=float, default=MAX_RUNTIME_HARD_CAP_MINUTES)
    run_p.add_argument("--auto-promote", dest="auto_promote", action="store_true", default=True)
    run_p.add_argument("--no-auto-promote", dest="auto_promote", action="store_false")
    run_p.add_argument("--mock", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.command != "run":
        return 1

    in_path = Path(args.input)
    in_text = in_path.read_text(encoding="utf-8")
    in_issues = verify_packet_zero_pii(in_path, in_text)
    if in_issues:
        print(f"FAIL: Input packet failed zero-PII scan ({len(in_issues)} issue(s)).", file=sys.stderr)
        return 2

    packet = json.loads(in_text)
    pkt_budget = packet.get("effective_max_runtime_minutes")
    eff_limit = min(float(args.max_runtime_minutes), MAX_RUNTIME_HARD_CAP_MINUTES)
    if isinstance(pkt_budget, (int, float)) and pkt_budget > 0:
        eff_limit = min(eff_limit, float(pkt_budget))

    result = run_public_evolution(
        input_packet=packet,
        max_rounds=args.max_rounds,
        max_runtime_minutes=eff_limit,
        auto_promote=args.auto_promote,
        mock=args.mock,
    )

    out_path = Path(args.output)
    out_text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    out_issues = verify_packet_zero_pii(out_path, out_text)
    if out_issues:
        print(f"FAIL: Output packet failed zero-PII scan ({len(out_issues)} issue(s)).", file=sys.stderr)
        return 3

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(out_text, encoding="utf-8")

    # Emit ONLY aggregate numeric metadata to public stdout (zero packet prose)
    print(
        json.dumps(
            {
                "status": "ok",
                "from_version": result["from_version"],
                "to_version": result["to_version"],
                "decision": result["decision"],
                "stop_reason": result["stop_reason"],
                "rounds_executed": result["rounds_executed"],
                "elapsed_minutes": result["elapsed_minutes"],
                "updated_checkpoints": result["updated_checkpoints"],
                "privacy_findings": 0,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
