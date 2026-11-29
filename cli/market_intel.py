#!/usr/bin/env python3
"""Market Intelligence Radar CLI (`irt-intel`) — Technical Regime + Trusted News Shock Detector.

Zero external runtime dependencies (Python stdlib only) and strictly zero PII.
Generates a unified `00_context_packet.md` (and optional JSON) combining:
1. Technical indicators with explicit trading date (`trade_date`) per symbol
   (MA20/MA60/MA200, RSI-14, 20D drawdown, Volume Ratio, Gap %)
2. Trusted-source news filtering:
   - Strictly within the last 3 days (`max_age_days=3`)
   - Publisher tier matched ONLY against the RSS `<source>` field (never the headline)
   - Whole-word boundary matching for English keywords (prevents "war" matching "software", "ban" matching "bank")
3. Automatic Event Shock / Reversal regime classification & dynamic weight summary
   (descriptive risk synthesis only — no prescriptive trading action directives).
"""

from __future__ import annotations

import argparse
import email.utils
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Pattern, Sequence, Tuple

from cli.quote_fetch import (
    USER_AGENT,
    normalize_etf_symbol,
    normalize_tw_symbol,
    parse_symbol_list,
    unix_ts_to_trade_date,
)

# Trusted news publishers whitelist (matched ONLY against RSS <source> field)
TIER1_PUBLISHERS = (
    "reuters",
    "bloomberg",
    "wall street journal",
    "wsj",
    "financial times",
    "associated press",
    "ap news",
    "sec.gov",
    "pr newswire",
    "business wire",
    "中央社",
    "cna",
    "公開資訊觀測站",
)

TIER2_PUBLISHERS = (
    "cnbc",
    "yahoo finance",
    "barron's",
    "barrons",
    "marketwatch",
    "investing.com",
    "nikkei",
    "經濟日報",
    "工商時報",
    "鉅亨網",
    "cnyes",
    "moneydj",
    "財訊",
    "商業周刊",
    "數位時代",
    "科技新報",
)

# High-impact event shock keywords (Governance / Regulatory / Supply Chain / Guidance)
SHOCK_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "TYPE_A_GOVERNANCE": (
        "resign", "resigns", "resigned", "resignation", "steps down", "stepped down",
        "ousted", "fired", "returns as ceo", "reinstated", "ceo", "chief executive", "successor",
        "辭職", "請辭", "復職", "回歸", "執行長", "董事長", "換帥", "內鬥", "卸任",
    ),
    "TYPE_B_FUNDAMENTAL_SHOCK": (
        "ban", "bans", "banned", "export control", "export controls", "sanction", "sanctions",
        "antitrust", "investigation", "subpoena", "guidance cut", "slashes outlook",
        "order cut", "recall", "layoff", "layoffs",
        "禁令", "制裁", "出口管制", "砍單", "下修財測", "反壟斷", "調查", "召回",
    ),
    "TYPE_C_MACRO_TARIFF": (
        "tariff", "tariffs", "fed rate", "recession", "war", "geopolitical", "currency",
        "關稅", "升息", "降息", "匯率", "地緣政治", "景氣衰退",
    ),
    "REVERSAL_CATALYST": (
        "reinstated", "returns", "lifted", "approved", "beats estimates", "raises guidance",
        "復職", "回歸", "解禁", "撤銷禁令", "上修財測", "優於預期",
    ),
}


def _is_ascii_term(term: str) -> bool:
    return all(ord(ch) < 128 for ch in term)


def _compile_whole_word_pattern(term: str) -> Pattern[str]:
    escaped = re.escape(term)
    if _is_ascii_term(term):
        # Strict ASCII word boundaries so "ban" does not match "bank" and "war" does not match "software"
        return re.compile(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])", re.IGNORECASE)
    return re.compile(escaped, re.IGNORECASE)


TIER1_PATTERNS: Tuple[Pattern[str], ...] = tuple(_compile_whole_word_pattern(p) for p in TIER1_PUBLISHERS)
TIER2_PATTERNS: Tuple[Pattern[str], ...] = tuple(_compile_whole_word_pattern(p) for p in TIER2_PUBLISHERS)
SHOCK_PATTERNS: Dict[str, Tuple[Pattern[str], ...]] = {
    tag: tuple(_compile_whole_word_pattern(kw) for kw in kws)
    for tag, kws in SHOCK_KEYWORDS.items()
}


@dataclass
class TechnicalSnapshot:
    market: str
    symbol: str
    name: str
    currency: str
    trade_date: str
    close: Optional[float]
    change_1d_pct: Optional[float]
    change_5d_pct: Optional[float]
    change_20d_pct: Optional[float]
    ma20: Optional[float]
    ma60: Optional[float]
    ma200: Optional[float]
    rsi14: Optional[float]
    drawdown_20d_pct: Optional[float]
    volume_ratio_20d: Optional[float]
    gap_pct: Optional[float]
    regime: str
    signals: List[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class TrustedNewsItem:
    query: str
    title: str
    source: str
    tier: str  # TIER_1 | TIER_2
    published: str
    link: str
    event_tags: List[str] = field(default_factory=list)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_sma(values: Sequence[float], period: int) -> Optional[float]:
    if len(values) < period or period <= 0:
        return None
    return round(sum(values[-period:]) / period, 4)


def compute_rsi(closes: Sequence[float], period: int = 14) -> Optional[float]:
    if len(closes) < period + 1:
        return None
    gains: List[float] = []
    losses: List[float] = []
    for i in range(1, len(closes)):
        delta = closes[i] - closes[i - 1]
        gains.append(max(delta, 0.0))
        losses.append(max(-delta, 0.0))

    avg_gain = sum(gains[:period]) / period
    avg_loss = sum(losses[:period]) / period
    for i in range(period, len(gains)):
        avg_gain = (avg_gain * (period - 1) + gains[i]) / period
        avg_loss = (avg_loss * (period - 1) + losses[i]) / period

    if avg_loss == 0:
        return 100.0
    rs = avg_gain / avg_loss
    return round(100.0 - (100.0 / (1.0 + rs)), 2)


def classify_technical_regime(
    close: float,
    change_1d: Optional[float],
    change_5d: Optional[float],
    ma20: Optional[float],
    ma60: Optional[float],
    drawdown_20d: Optional[float],
    vol_ratio: Optional[float],
    gap_pct: Optional[float],
) -> Tuple[str, List[str]]:
    signals: List[str] = []
    if change_1d is not None and change_1d <= -5.0:
        signals.append(f"單日重挫 {change_1d:.2f}%（高波動警示）")
    if change_5d is not None and change_5d <= -10.0:
        signals.append(f"近 5 日急跌 {change_5d:.2f}%（異常賣壓）")
    if drawdown_20d is not None and drawdown_20d <= -15.0:
        signals.append(f"距 20 日高點回撤 {drawdown_20d:.2f}%")
    if change_1d is not None and change_1d >= 5.0 and (vol_ratio or 0) >= 1.4:
        signals.append(f"帶量強彈 +{change_1d:.2f}%（量比 {vol_ratio:.2f}x）")
    if gap_pct is not None and abs(gap_pct) >= 3.0:
        direction = "向上" if gap_pct > 0 else "向下"
        signals.append(f"{direction}跳空缺口 {gap_pct:+.2f}%")
    if ma20 is not None and close < ma20:
        signals.append("收盤跌破月線 (20MA)")
    if ma60 is not None and close < ma60:
        signals.append("收盤跌破季線 (60MA)")

    if (change_1d is not None and change_1d >= 5.0 and (vol_ratio or 1.0) >= 1.4) or (
        gap_pct is not None and gap_pct >= 4.0 and (change_1d or 0) >= 4.0
    ):
        return "EVENT_REVERSAL_BREAKOUT", signals
    if (
        (change_1d is not None and change_1d <= -5.0)
        or (change_5d is not None and change_5d <= -10.0)
        or (drawdown_20d is not None and drawdown_20d <= -18.0)
    ):
        return "EVENT_SHOCK_SELLOFF", signals
    if ma20 is not None and ma60 is not None and close > ma20 > ma60:
        return "UPTREND_HEALTHY", signals or ["多頭排列（站穩月線與季線之上）"]
    if ma60 is not None and close < ma60:
        return "DOWNTREND_BELOW_MA60", signals or ["位於季線之下（偏弱區間）"]
    return "CONSOLIDATION", signals or ["區間震盪整理"]


def compute_technical_from_yahoo_chart(payload: dict, market: str, fallback_symbol: str) -> TechnicalSnapshot:
    chart = payload.get("chart") or {}
    results = chart.get("result") or []
    if not results:
        err = (chart.get("error") or {}).get("description") or "No chart data"
        return TechnicalSnapshot(
            market=market, symbol=fallback_symbol, name=fallback_symbol, currency="N/A",
            trade_date="N/A", close=None, change_1d_pct=None, change_5d_pct=None, change_20d_pct=None,
            ma20=None, ma60=None, ma200=None, rsi14=None, drawdown_20d_pct=None,
            volume_ratio_20d=None, gap_pct=None, regime="UNAVAILABLE", error=err,
        )

    res = results[0]
    meta = res.get("meta") or {}
    gmtoffset = meta.get("gmtoffset", 0)
    timestamps = res.get("timestamp") or []
    quote = ((res.get("indicators") or {}).get("quote") or [{}])[0]
    raw_closes = quote.get("close") or []
    raw_opens = quote.get("open") or []
    raw_highs = quote.get("high") or []
    raw_vols = quote.get("volume") or []

    bars: List[Tuple[Optional[float], float, float, float, float]] = []
    for idx, (o, h, c, v) in enumerate(zip(raw_opens, raw_highs, raw_closes, raw_vols)):
        if isinstance(c, (int, float)) and c > 0:
            ts = timestamps[idx] if idx < len(timestamps) and isinstance(timestamps[idx], (int, float)) else None
            bars.append((
                float(ts) if ts is not None else None,
                float(o) if isinstance(o, (int, float)) else float(c),
                float(h) if isinstance(h, (int, float)) else float(c),
                float(c),
                float(v) if isinstance(v, (int, float)) else 0.0,
            ))

    if not bars:
        return TechnicalSnapshot(
            market=market, symbol=fallback_symbol, name=fallback_symbol,
            currency=str(meta.get("currency") or "USD"), trade_date="N/A", close=None,
            change_1d_pct=None, change_5d_pct=None, change_20d_pct=None,
            ma20=None, ma60=None, ma200=None, rsi14=None, drawdown_20d_pct=None,
            volume_ratio_20d=None, gap_pct=None, regime="UNAVAILABLE", error="No valid OHLCV bars",
        )

    closes = [b[3] for b in bars]
    highs = [b[2] for b in bars]
    vols = [b[4] for b in bars]

    latest_ts, latest_open, _, latest_close, latest_vol = bars[-1]
    effective_ts = latest_ts or meta.get("regularMarketTime")
    trade_date = unix_ts_to_trade_date(effective_ts, gmtoffset)

    change_1d = round(((latest_close - closes[-2]) / closes[-2]) * 100.0, 2) if len(closes) >= 2 else None
    change_5d = round(((latest_close - closes[-6]) / closes[-6]) * 100.0, 2) if len(closes) >= 6 else None
    change_20d = round(((latest_close - closes[-21]) / closes[-21]) * 100.0, 2) if len(closes) >= 21 else None
    gap_pct = round(((latest_open - closes[-2]) / closes[-2]) * 100.0, 2) if len(closes) >= 2 else None

    ma20 = compute_sma(closes, 20)
    ma60 = compute_sma(closes, 60)
    ma200 = compute_sma(closes, 200)
    rsi14 = compute_rsi(closes, 14)

    recent_high_20 = max(highs[-20:]) if highs else latest_close
    drawdown_20d = round(((latest_close - recent_high_20) / recent_high_20) * 100.0, 2) if recent_high_20 else None

    vol_window = [v for v in vols[-21:-1] if v > 0]
    vol_ratio = round(latest_vol / (sum(vol_window) / len(vol_window)), 2) if vol_window and latest_vol > 0 else None

    regime, signals = classify_technical_regime(
        latest_close, change_1d, change_5d, ma20, ma60, drawdown_20d, vol_ratio, gap_pct
    )

    return TechnicalSnapshot(
        market=market,
        symbol=str(meta.get("symbol") or fallback_symbol),
        name=str(meta.get("shortName") or meta.get("longName") or fallback_symbol),
        currency=str(meta.get("currency") or "USD"),
        trade_date=trade_date,
        close=round(latest_close, 4),
        change_1d_pct=change_1d,
        change_5d_pct=change_5d,
        change_20d_pct=change_20d,
        ma20=ma20,
        ma60=ma60,
        ma200=ma200,
        rsi14=rsi14,
        drawdown_20d_pct=drawdown_20d,
        volume_ratio_20d=vol_ratio,
        gap_pct=gap_pct,
        regime=regime,
        signals=signals,
    )


def fetch_technical_snapshot(symbol: str, market: str, timeout: float = 10.0) -> TechnicalSnapshot:
    encoded = urllib.parse.quote(symbol, safe="")
    url = f"https://query1.finance.yahoo.com/v8/finance/chart/{encoded}?interval=1d&range=1y"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        return compute_technical_from_yahoo_chart(payload, market=market, fallback_symbol=symbol)
    except Exception as exc:
        return TechnicalSnapshot(
            market=market, symbol=symbol, name=symbol,
            currency="TWD" if symbol.endswith((".TW", ".TWO")) else "USD",
            trade_date="N/A", close=None, change_1d_pct=None, change_5d_pct=None, change_20d_pct=None,
            ma20=None, ma60=None, ma200=None, rsi14=None, drawdown_20d_pct=None,
            volume_ratio_20d=None, gap_pct=None, regime="UNAVAILABLE", error=str(exc),
        )


def classify_publisher_tier(source_name: str) -> Optional[str]:
    """Match publisher tier STRICTLY against the source field (never against headline text)."""
    cleaned = source_name.strip()
    if not cleaned:
        return None
    if any(pat.search(cleaned) for pat in TIER1_PATTERNS):
        return "TIER_1"
    if any(pat.search(cleaned) for pat in TIER2_PATTERNS):
        return "TIER_2"
    return None


def detect_event_tags(text: str) -> List[str]:
    """Match event shock keywords using whole-word boundaries for ASCII terms."""
    tags: List[str] = []
    for tag, patterns in SHOCK_PATTERNS.items():
        if any(pat.search(text) for pat in patterns):
            tags.append(tag)
    return tags


def parse_rss_datetime(pub_date: str) -> Optional[datetime]:
    raw = pub_date.strip()
    if not raw:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        pass
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_google_news_rss(
    xml_text: str,
    query: str,
    max_items: int = 6,
    max_age_days: int = 3,
    now_utc: Optional[datetime] = None,
) -> List[TrustedNewsItem]:
    """Parse Google News RSS with strict 3-day recency and source-field-only tier checks."""
    ref_now = now_utc or utc_now()
    cutoff = ref_now - timedelta(days=max_age_days)
    root = ET.fromstring(xml_text)
    items: List[TrustedNewsItem] = []

    for elem in root.findall("./channel/item"):
        title = (elem.findtext("title") or "").strip()
        link = (elem.findtext("link") or "").strip()
        pub_date = (elem.findtext("pubDate") or "").strip()

        # 1. Enforce recency <= max_age_days (default 3 days)
        pub_dt = parse_rss_datetime(pub_date)
        if pub_dt is None or pub_dt < cutoff or pub_dt > ref_now + timedelta(days=1):
            continue

        # 2. Match ONLY against the RSS <source> element (never title text)
        source_el = elem.find("source")
        source_name = (source_el.text or "").strip() if source_el is not None and source_el.text else ""
        tier = classify_publisher_tier(source_name)
        if not tier:
            continue

        # 3. Strip trailing " - <Source>" before whole-word keyword scan so source names don't pollute tags
        clean_headline = title
        if source_name and clean_headline.endswith(f" - {source_name}"):
            clean_headline = clean_headline[: -(len(source_name) + 3)].strip()

        tags = detect_event_tags(clean_headline)
        items.append(
            TrustedNewsItem(
                query=query,
                title=title,
                source=source_name,
                tier=tier,
                published=pub_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                link=link,
                event_tags=tags,
            )
        )
        if len(items) >= max_items:
            break

    items.sort(key=lambda x: (0 if x.tier == "TIER_1" else 1, 0 if x.event_tags else 1))
    return items


def fetch_trusted_news(
    query: str,
    lang: str = "en",
    max_items: int = 5,
    max_age_days: int = 3,
    timeout: float = 10.0,
) -> List[TrustedNewsItem]:
    scoped_query = f"{query} when:{max_age_days}d"
    encoded_q = urllib.parse.quote(scoped_query)
    if lang == "zh-TW":
        url = f"https://news.google.com/rss/search?q={encoded_q}&hl=zh-TW&gl=TW&ceid=TW:zh-Hant"
    else:
        url = f"https://news.google.com/rss/search?q={encoded_q}&hl=en-US&gl=US&ceid=US:en"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_text = resp.read().decode("utf-8", errors="replace")
        return parse_google_news_rss(xml_text, query=query, max_items=max_items, max_age_days=max_age_days)
    except Exception:
        return []


def determine_overall_regime(
    technicals: Sequence[TechnicalSnapshot],
    news_items: Sequence[TrustedNewsItem],
) -> Tuple[str, Dict[str, int], str]:
    has_reversal_news = any("REVERSAL_CATALYST" in n.event_tags and n.tier == "TIER_1" for n in news_items)
    has_shock_news = any(
        any(t in {"TYPE_A_GOVERNANCE", "TYPE_B_FUNDAMENTAL_SHOCK"} for t in n.event_tags)
        and n.tier == "TIER_1"
        for n in news_items
    )
    has_tech_reversal = any(t.regime == "EVENT_REVERSAL_BREAKOUT" for t in technicals)
    has_tech_shock = any(t.regime == "EVENT_SHOCK_SELLOFF" for t in technicals)

    if has_reversal_news or has_tech_reversal:
        return (
            "EVENT_REVERSAL",
            {"news_events": 45, "technical_price": 35, "fundamentals_claude": 20, "chips_risk": 0},
            "偵測到反轉催化訊號或帶量跳空突破：系統自動調升新聞事件與技術結構評估權重（僅供客觀風險判讀）。",
        )
    if has_shock_news or has_tech_shock:
        return (
            "EVENT_SHOCK",
            {"news_events": 40, "technical_price": 35, "fundamentals_claude": 15, "chips_risk": 10},
            "偵測到 3 天內可信重大事件衝擊或異常急殺：系統自動將財報評估權重下調至 15%，優先檢視事件性質與量價結構。",
        )
    return (
        "NORMAL",
        {"news_events": 25, "technical_price": 25, "fundamentals_claude": 30, "chips_risk": 20},
        "常態波動期：維持平衡評估權重（財報底氣上限 30%）。",
    )


def generate_mock_intel(
    tw: Sequence[str], us: Sequence[str], etf: Sequence[str]
) -> Tuple[List[TechnicalSnapshot], List[TrustedNewsItem]]:
    now_iso = utc_now_iso()
    mock_date = now_iso[:10]
    technicals: List[TechnicalSnapshot] = []
    for raw in tw:
        sym = normalize_tw_symbol(raw)
        technicals.append(
            TechnicalSnapshot(
                market="tw", symbol=sym, name=f"{sym} (Mock)", currency="TWD", trade_date=mock_date,
                close=960.0, change_1d_pct=-3.2, change_5d_pct=-7.8, change_20d_pct=-5.1,
                ma20=1010.0, ma60=985.0, ma200=890.0, rsi14=36.4,
                drawdown_20d_pct=-11.2, volume_ratio_20d=1.65, gap_pct=-2.4,
                regime="DOWNTREND_BELOW_MA60",
                signals=["收盤跌破月線 (20MA)", "收盤跌破季線 (60MA)"],
            )
        )
    for raw in us:
        sym = raw.strip().upper()
        technicals.append(
            TechnicalSnapshot(
                market="us", symbol=sym, name=f"{sym} (Mock)", currency="USD", trade_date=mock_date,
                close=118.5, change_1d_pct=-6.4, change_5d_pct=-14.2, change_20d_pct=-19.5,
                ma20=138.0, ma60=132.0, ma200=115.0, rsi14=28.9,
                drawdown_20d_pct=-22.4, volume_ratio_20d=2.35, gap_pct=-4.1,
                regime="EVENT_SHOCK_SELLOFF",
                signals=["單日重挫 -6.40%（高波動警示）", "近 5 日急跌 -14.20%（異常賣壓）", "向下跳空缺口 -4.10%"],
            )
        )
    for raw in etf:
        sym = normalize_etf_symbol(raw)
        technicals.append(
            TechnicalSnapshot(
                market="etf", symbol=sym, name=f"{sym} (Mock)",
                currency="TWD" if sym.endswith((".TW", ".TWO")) else "USD", trade_date=mock_date,
                close=535.0, change_1d_pct=-0.8, change_5d_pct=-1.5, change_20d_pct=1.2,
                ma20=532.0, ma60=520.0, ma200=490.0, rsi14=52.0,
                drawdown_20d_pct=-2.1, volume_ratio_20d=1.05, gap_pct=-0.2,
                regime="UPTREND_HEALTHY",
                signals=["多頭排列（站穩月線與季線之上）"],
            )
        )

    news = [
        TrustedNewsItem(
            query=us[0] if us else "NVDA",
            title="Sample Tier-1 Governance Event: CEO resignation rattles semiconductor supply chain despite record quarter - Reuters",
            source="Reuters",
            tier="TIER_1",
            published=now_iso,
            link="https://www.reuters.com/",
            event_tags=["TYPE_A_GOVERNANCE"],
        ),
        TrustedNewsItem(
            query=tw[0] if tw else "2330",
            title="美系大廠消息面震盪引發台股 AI 供應鏈波動，法人關注量縮止跌訊號 - 經濟日報",
            source="經濟日報",
            tier="TIER_2",
            published=now_iso,
            link="https://money.udn.com/",
            event_tags=[],
        ),
    ]
    return technicals, news


def render_context_markdown(
    technicals: Sequence[TechnicalSnapshot],
    news_items: Sequence[TrustedNewsItem],
    generated_at: str,
) -> str:
    regime, weights, guidance = determine_overall_regime(technicals, news_items)
    lines = [
        "# 00_Context_Packet｜跨市場技術線型與可信新聞數據包",
        "",
        f"- **產生時間（UTC）**：`{generated_at}`",
        f"- **自動判定市場狀態（Regime）**：**`{regime}`**",
        f"- **動態評估權重**：可信新聞 **{weights['news_events']}%** ｜ 技術線型 **{weights['technical_price']}%** ｜ Claude 財報底氣 **{weights['fundamentals_claude']}%** ｜ 籌碼風控 **{weights['chips_risk']}%**",
        f"- **狀態摘要**：{guidance}",
        "",
        "---",
        "",
        "## 一、技術線型與量價結構快照（供 Gemini Pro #2 判讀）",
        "",
        "| 市場 | 代號 | 交易日 | 收盤 | 1D | 5D | 20D回撤 | MA20 | MA60 | RSI14 | 量比 | 價格狀態（Regime） | 關鍵訊號 |",
        "| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for t in technicals:
        if t.error:
            lines.append(f"| `{t.market}` | **{t.symbol}** | `{t.trade_date}` | ERR | - | - | - | - | - | - | - | `{t.regime}` | `{t.error}` |")
            continue
        ma20_s = f"{t.ma20:,.2f}" if t.ma20 is not None else "N/A"
        ma60_s = f"{t.ma60:,.2f}" if t.ma60 is not None else "N/A"
        rsi_s = f"{t.rsi14:.1f}" if t.rsi14 is not None else "N/A"
        vr_s = f"{t.volume_ratio_20d:.2f}x" if t.volume_ratio_20d is not None else "N/A"
        dd_s = f"{t.drawdown_20d_pct:+.1f}%" if t.drawdown_20d_pct is not None else "N/A"
        c1 = f"{t.change_1d_pct:+.2f}%" if t.change_1d_pct is not None else "N/A"
        c5 = f"{t.change_5d_pct:+.2f}%" if t.change_5d_pct is not None else "N/A"
        sig_s = "；".join(t.signals[:2]) if t.signals else "-"
        lines.append(
            f"| `{t.market}` | **{t.symbol}** | `{t.trade_date}` | {t.close:,.2f} | {c1} | {c5} | {dd_s} | {ma20_s} | {ma60_s} | {rsi_s} | {vr_s} | `{t.regime}` | {sig_s} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 二、近 3 日可信來源新聞事件雷達（僅比對來源欄 Tier-1 / Tier-2，整詞比對關鍵字｜供 Gemini Pro #1 判讀）",
        "",
    ])
    if not news_items:
        lines.append("- 近 3 天內未檢出符合可信來源白名單之新聞。")
    else:
        for idx, n in enumerate(news_items, start=1):
            tag_str = f" `{' / '.join(n.event_tags)}`" if n.event_tags else ""
            lines.append(f"{idx}. **[{n.tier}]**{tag_str} {n.title}")
            lines.append(f"   - 來源：`{n.source}` ｜ 查詢關鍵字：`{n.query}` ｜ 發布時間（UTC）：`{n.published}`")
            lines.append(f"   - 連結：{n.link}")

    lines.extend([
        "",
        "---",
        "",
        "## 三、四帳號客觀分工步驟（Shared Hub Workflow）",
        "1. **Gemini Pro #1（新聞事件官）**：讀取第二節 + 即時查核，產出 `01_news_event_brief.md`（標註 Type A/B/C/D 與台股供應鏈外溢影響）。",
        "2. **Gemini Pro #2（技術線型官）**：讀取第一節技術矩陣，產出 `02_technical_regime.md`（標記價格結構、關鍵均線／缺口與量能狀態）。",
        "3. **Claude Pro #1（財報底氣官，權重強制鎖定受控）**：評估事件是否動搖未來 4 季現金流與護城河，產出 `03_fundamental_redteam.md`。",
        "4. **Gemini Pro #3（動態權重總裁判）**：讀取上述三份報告並套用動態權重，產出客觀綜合風險評估與矛盾點彙整 `04_final_verdict.md`（**不輸出買賣行動指令**，最終操作決策由投資人自行裁決）。",
    ])
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="irt-intel",
        description="Generate v2 Technical Regime + 3-Day Trusted News Event context packet.",
    )
    parser.add_argument("--tw", action="append", help="Taiwan stock tickers (e.g. 2330,2382)")
    parser.add_argument("--us", action="append", help="US stock tickers (e.g. NVDA,AAPL)")
    parser.add_argument("--etf", action="append", help="ETF tickers (e.g. 0050,VOO)")
    parser.add_argument("--news-query", action="append", help="Extra trusted news search queries")
    parser.add_argument("--max-news", type=int, default=4, help="Max trusted news items per query")
    parser.add_argument("--max-age-days", type=int, default=3, help="Max news age in days (default: 3)")
    parser.add_argument("--out-md", help="Write Markdown context packet to file")
    parser.add_argument("--out-json", help="Write JSON context packet to file")
    parser.add_argument("--mock", action="store_true", help="Use deterministic offline mock data")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout seconds")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    tw_list = parse_symbol_list(args.tw)
    us_list = parse_symbol_list(args.us)
    etf_list = parse_symbol_list(args.etf)
    extra_queries = parse_symbol_list(args.news_query)

    if not any((tw_list, us_list, etf_list, extra_queries)):
        parser.error("Provide at least one ticker via --tw, --us, --etf, or --news-query.")

    generated_at = utc_now_iso()
    if args.mock:
        technicals, news_items = generate_mock_intel(tw_list, us_list, etf_list)
    else:
        technicals = []
        for raw in tw_list:
            technicals.append(fetch_technical_snapshot(normalize_tw_symbol(raw), market="tw", timeout=args.timeout))
        for raw in us_list:
            technicals.append(fetch_technical_snapshot(raw.strip().upper(), market="us", timeout=args.timeout))
        for raw in etf_list:
            technicals.append(fetch_technical_snapshot(normalize_etf_symbol(raw), market="etf", timeout=args.timeout))

        news_items = []
        seen_titles = set()
        for q in us_list:
            for item in fetch_trusted_news(
                f"{q} stock", lang="en", max_items=args.max_news, max_age_days=args.max_age_days, timeout=args.timeout
            ):
                if item.title not in seen_titles:
                    seen_titles.add(item.title)
                    news_items.append(item)
        for q in tw_list:
            for item in fetch_trusted_news(
                f"{q} 台股", lang="zh-TW", max_items=args.max_news, max_age_days=args.max_age_days, timeout=args.timeout
            ):
                if item.title not in seen_titles:
                    seen_titles.add(item.title)
                    news_items.append(item)
        for q in extra_queries:
            lang = "zh-TW" if any("\u4e00" <= ch <= "\u9fff" for ch in q) else "en"
            for item in fetch_trusted_news(
                q, lang=lang, max_items=args.max_news, max_age_days=args.max_age_days, timeout=args.timeout
            ):
                if item.title not in seen_titles:
                    seen_titles.add(item.title)
                    news_items.append(item)

    md_text = render_context_markdown(technicals, news_items, generated_at)
    regime, weights, guidance = determine_overall_regime(technicals, news_items)

    if args.out_md:
        p = Path(args.out_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md_text + "\n", encoding="utf-8")
        print(f"[irt-intel] Wrote Markdown context packet to {p}")
    else:
        print(md_text)

    if args.out_json:
        pj = Path(args.out_json)
        pj.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "generated_at_utc": generated_at,
            "regime": regime,
            "dynamic_weights": weights,
            "guidance": guidance,
            "technicals": [asdict(t) for t in technicals],
            "trusted_news": [asdict(n) for n in news_items],
        }
        pj.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[irt-intel] Wrote JSON context packet to {pj}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
