#!/usr/bin/env python3
"""Market Intelligence Radar CLI (`irt-intel`) — Technical Regime + Trusted News Shock Detector.

Zero external runtime dependencies (Python stdlib only) and strictly zero PII.
Generates a unified `00_context_packet.md` (and optional JSON) combining:
1. Technical indicators with explicit trading date (`trade_date`) per symbol
   (MA20/MA60/MA200, RSI-14, 20D drawdown, Volume Ratio, Gap %) and explicit
   warning in `signals` when the latest trading bar's close is missing.
2. Trusted-source news filtering:
   - Strictly within the last 3 days (`max_age_days=3`)
   - Publisher tier matched ONLY against the RSS `<source>` field (never the headline)
   - Whole-word & inflection/hyphen-aware event phrase matching:
     * Governance shocks require executive/board role + transition verb (not bare role names)
     * Reversal catalysts require explicit reversal event phrases (not bare "returns"/"回歸")
   - Sort all filtered trusted items (Tier-1 + event-tagged first) BEFORE truncating to `max_items`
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


def _is_ascii_term(term: str) -> bool:
    return all(ord(ch) < 128 for ch in term)


def _compile_whole_word_pattern(term: str) -> Pattern[str]:
    escaped = re.escape(term)
    if _is_ascii_term(term):
        return re.compile(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])", re.IGNORECASE)
    return re.compile(escaped, re.IGNORECASE)


def _w(expr: str) -> Pattern[str]:
    """Compile an ASCII regex expression with strict alphanumeric word boundaries."""
    return re.compile(rf"(?<![A-Za-z0-9])(?:{expr})(?![A-Za-z0-9])", re.IGNORECASE)


TIER1_PATTERNS: Tuple[Pattern[str], ...] = tuple(_compile_whole_word_pattern(p) for p in TIER1_PUBLISHERS)
TIER2_PATTERNS: Tuple[Pattern[str], ...] = tuple(_compile_whole_word_pattern(p) for p in TIER2_PUBLISHERS)

# Reusable executive/governance role expressions (NEVER matched alone; must pair with transition verb/event)
_EN_ROLE = (
    r"ceo|cfo|coo|cto|chief[\s-]+(?:executive|financial|operating|technology)(?:[\s-]+officer)?"
    r"|chair(?:man|woman|person)?|president|founder|co[\s-]?founder|director|executive|leadership|board"
)
_EN_TRANSITION = (
    r"resign(?:s|ed|ing|ations?)?|quit(?:s|ting)?|retir(?:e|es|ed|ing|ement)"
    r"|step(?:s|ped|ping)?[\s-]+(?:down|aside)|oust(?:s|ed|ing|er)?"
    r"|fire(?:s|d|ing)?|dismiss(?:es|ed|ing|al)?|suspend(?:s|ed|ing|sion)?"
    r"|remov(?:e|es|ed|ing|al)|replac(?:e|es|ed|ing|ement)|depart(?:s|ed|ing|ure)?"
    r"|exit(?:s|ed|ing)?|reinstat(?:e|es|ed|ing|ement)|shake[\s-]?up|overhaul"
    r"|succession|successor|turmoil|drama|infighting|proxy[\s-]+fight"
)
# G2c: role and verb may be separated by commas / parentheses / dashes and short tokens such as an age or number
# (e.g. "CFO, 58, retires", "CEO (61) to retire", "Chief Financial Officer Jane Doe, 58, plans to retire").
_EN_SEP = r"[\s,;:()\[\]\u2013\u2014]+"
_EN_WORD_GAP = rf"(?:['\u2019]?s)?(?:{_EN_SEP}[a-z0-9'\u2019$&.%-]+){{0,5}}{_EN_SEP}"
_ZH_ROLE = r"(?:執行長|董事長|副董事長|總裁|副總裁|總經理|財務長|營運長|技術長|創辦人|獨董|獨立董事|董事會|高層|CEO|CFO)"
_ZH_TRANSITION_UNAMBIGUOUS = (
    r"辭職|請辭|閃辭|辭任|去職|下台|停職|撤換|解職|解任|免職|逼宮|換帥|內鬥|經營權之爭|卸任|復職|官復原職|回任"
)
# One character inside the same Chinese clause (never crosses ，。； or their ASCII / exclamation counterparts)
_ZH_CLAUSE_CHAR = r"[^，。；,;！？!?\n]"

# G3c: Chinese 調查／搜索 use a WHITELIST of structures only (no lookahead/lookbehind exclusion lists).
# Enforcement bodies that may act as bare subject (e.g. 檢方調查、警方搜索)
_ZH_ENFORCER = (
    r"檢調|檢警|檢方|檢察官|檢察署|地檢署|高檢署|特偵組|調查局|調查站|調查處|調查官|廉政署|警方|警察|刑事局"
    r"|法務部|司法部|SEC|DOJ|FBI|FTC"
)
# Regulators / trade authorities (in the longer "agency + 對/針對… + 調查" form they also need an explicit action verb)
_ZH_REGULATOR = (
    r"金管會|證期局|銀行局|保險局|檢查局|公平會|證交所|櫃買中心|國稅局|海關|主管機關|監管機關|監管機構|監管單位"
    r"|監理機關|執法機關|執法單位|商務部|證監會|證券交易委員會|市場監管總局|市監總局|反壟斷機構|競爭主管機關"
    r"|歐盟執委會|歐盟委員會|歐盟|美方|貿易代表署|USTR|國際貿易委員會"
)
_ZH_AGENCY = rf"(?:{_ZH_ENFORCER}|{_ZH_REGULATOR})"
# Adverbs / time words that may sit between an agency subject and its action
_ZH_PROBE_ADV = (
    r"已經|已|正在|正|將會|將|也|亦|再度|再次|再|首度|首次|隨即|立即|主動|持續|全面|深入|擴大|大舉|連夜|同步|聯手"
    r"|日前|近日|稍早|今天|今日|今|昨天|昨日|昨|上週|本週|目前|隨後|分頭|兵分[多兩二三四五六七八九十數0-9]+路"
)
# Action verbs that make 調查／搜索 the predicate of an agency
_ZH_PROBE_VERB = r"展開|啟動|立案|發動|介入|進行|著手|開始|宣布|宣佈|決定|重啟|正式|依法"
_ZH_PROBE_CONN = rf"(?:{_ZH_PROBE_ADV}|{_ZH_PROBE_VERB})"
# Prepositions introducing the probed target / raided location (金管會對該公司展開調查、檢調赴總部搜索)
_ZH_PROBE_PREP = r"(?:對|針對|就|赴|前往|到|至|進入|直搗)"
# Fixed enforcement compounds ending in 調查
_ZH_PROBE_MOD = (
    r"刑事|司法|行政|內部|專案|懲戒|反傾銷|反補貼|反壟斷|反托拉斯|雙反|301|337|232|國安|舞弊|弊案|內線交易|不法|違規"
    r"|貪汙|貪污|洗錢"
)
_ZH_PROBE_TARGET = r"(?:調查|搜索)"
# G3d: governments / oversight bodies that may launch a probe (only used as the subject of 展開／啟動／立案／發動＋調查)
_ZH_PROBE_GOV = (
    r"美國|中國|中方|陸方|日本|韓國|英國|德國|法國|印度|歐洲|我國|政府|當局|官方|國會|參議院|眾議院|董事會|審計委員會"
)
# G3d: generic institution suffixes after 遭／被 (遭美國聯邦貿易委員會調查、被新加坡金融管理局搜索)
_ZH_INSTITUTION_SUFFIX = r"(?:委員會|管理局|交易所|機關|法院|政府|當局|部|署|局|廳|院)"
# G3d: noun / statistical use of 調查／搜索. Before the G3c structures run, the 調查／搜索 inside these spans is
# replaced by a neutral mark, so 商務部調查顯示…、被調查機構評為…、被搜索次數最多… never form an enforcement
# structure. This is a pre-processing step on the text; the TYPE_B structures themselves stay lookaround-free.
_ZH_SURVEY_NOUN_USE = re.compile(
    r"調查((?:報告|結果)?(?:顯示|指出)|數據|統計|機構|樣本|問卷"
    r"|(?:者|對象)(?:中|多數|普遍|約|近|逾|超過|[0-9０-９一二三四五六七八九十百千兩半]))"
)
_ZH_SEARCH_NOUN_USE = re.compile(
    r"搜索(的?(?:次數|頻率|頻次|量|排名|熱度|趨勢|引擎|關鍵字|關鍵詞|字詞|指數|結果|最多|最高|最頻繁))"
)
_ZH_NEUTRAL_MARK = "〓"


def _neutralise_zh_noun_use(text: str) -> str:
    """G3d: mark survey / search-statistic uses of 調查／搜索 so they cannot match the enforcement structures."""
    text = _ZH_SURVEY_NOUN_USE.sub(_ZH_NEUTRAL_MARK + r"\1", text)
    return _ZH_SEARCH_NOUN_USE.sub(_ZH_NEUTRAL_MARK + r"\1", text)


# High-impact event regex patterns (whole-word, inflection & hyphen aware, no bare role or bare "returns"/"回歸")
SHOCK_PATTERNS: Dict[str, Tuple[Pattern[str], ...]] = {
    "TYPE_A_GOVERNANCE": (
        # English: unambiguous resignation/ouster/reinstatement terms
        _w(r"resign(?:s|ed|ing|ations?)|step(?:s|ped|ping)?[\s-]+down|oust(?:s|ed|ing|er)?|reinstat(?:e|es|ed|ing|ement)|proxy[\s-]+fight|boardroom[\s-]+battle"),
        # English: executive role + transition/quit/retire/turmoil verb/noun in either order
        _w(rf"(?:{_EN_ROLE}){_EN_WORD_GAP}(?:{_EN_TRANSITION})"),
        _w(rf"(?:{_EN_TRANSITION}){_EN_WORD_GAP}(?:{_EN_ROLE})"),
        # English: executive explicitly returning to leadership role
        _w(rf"(?:{_EN_ROLE})\s+return(?:s|ed|ing)?\s+(?:as\s+(?:{_EN_ROLE})|to\s+(?:helm|lead|office|role|board|post)|after\b)"),
        _w(rf"return(?:s|ed|ing)?\s+as\s+(?:{_EN_ROLE})"),
        # Chinese: unambiguous governance transition terms (incl. 辭任)
        re.compile(rf"(?:{_ZH_TRANSITION_UNAMBIGUOUS})"),
        # Chinese: executive role + 退休/離職/交棒/辭任 (requires role so 勞工退休/員工離職率 do not trigger)
        # G2c: up to 12 characters apart, but only inside the same clause (never across ，。；)
        re.compile(rf"{_ZH_ROLE}{_ZH_CLAUSE_CHAR}{{0,12}}(?:退休|離職|交棒|辭任)"),
        re.compile(rf"(?:辭任|交棒)[^，。；\n]{{0,4}}{_ZH_ROLE}"),
        # Chinese: executive role + 回歸 / 重掌 (explicitly requires role, never matches 營收回歸)
        re.compile(rf"{_ZH_ROLE}[^，。；\n]{{0,4}}(?:回歸|重掌)"),
    ),
    "TYPE_B_FUNDAMENTAL_SHOCK": (
        # English: bans, export-control(s), sanctions, antitrust, investigations, probes, recalls, order/guidance cuts, layoffs, bankruptcy
        _w(r"ban(?:s|ned|ning)?"),
        _w(r"export[\s-]+control(?:s|led|ling)?"),
        _w(r"sanction(?:s|ed|ing)?"),
        _w(r"anti[\s-]?trust"),
        _w(r"investigat(?:e|es|ed|ing|ion|ions)"),
        _w(r"(?:sec|doj|ftc|regulator(?:s|y)?|antitrust|criminal|fraud|federal|government|authorities|us|eu|china)\s+prob(?:e|es|ed|ing)"),
        _w(r"prob(?:e|es|ed|ing)\s+(?:into|over)"),
        _w(r"subpoena(?:s|ed|ing)?|indict(?:s|ed|ing|ment|ments)?"),
        _w(r"guidance[\s-]+cut(?:s)?|order[\s-]+cut(?:s)?"),
        _w(r"(?:cut|cuts|cutting|slash|slashes|slashed|slashing|lower|lowers|lowered|lowering|trim|trims|trimmed|trimming)(?:\s+[a-z0-9'-]+){0,2}\s+(?:guidance|outlook|forecast|forecasts|orders?)"),
        _w(r"recall(?:s|ed|ing)?"),
        _w(r"layoff(?:s)?|lay[\s-]+off(?:s)?|laid[\s-]+off"),
        _w(r"debt[\s-]+default|bond[\s-]+default|bankrupt(?:cy)?|insolven(?:cy|t)|delist(?:s|ed|ing)?"),
        # Chinese: unambiguous regulatory/legal/supply-chain fundamental shocks
        re.compile(r"禁令|制裁|出口管制|砍單|掉單|下修財測|財測下修|反壟斷|召回|檢調|約談|起訴|羈押|交保|掏空|假帳|財報不實|違約|下市|裁員"),
        # Chinese G3c: 調查／搜索 judged as shock ONLY via the whitelisted structures below
        # (a) fixed enforcement compounds: 調查局、搜索票、反傾銷調查、突擊搜索 …
        re.compile(rf"調查局|調查官|調查站|調查處|搜索票|搜索令|搜索扣押|突擊搜索|大動作搜索|兵分[多兩二三四五六七八九十數0-9]+路搜索|(?:{_ZH_PROBE_MOD})調查"),
        # (b) enforcement / regulatory agency as subject (agency + optional adverb/verb directly before the action):
        #     檢方調查、警方搜索、檢調今搜索、金管會介入調查、主管機關展開調查、公平會調查
        #     (an unrelated noun in between, as in 歐盟消費者信心調查, breaks the subject structure)
        re.compile(rf"{_ZH_AGENCY}{_ZH_PROBE_CONN}*{_ZH_PROBE_TARGET}"),
        #     agency + target/location: 檢調赴總部搜索、SEC對特斯拉調查、金管會對該公司展開調查
        #     (regulators additionally need an explicit action verb in this longer form)
        re.compile(rf"(?:{_ZH_ENFORCER}){_ZH_PROBE_CONN}*{_ZH_PROBE_PREP}{_ZH_CLAUSE_CHAR}{{1,12}}?{_ZH_PROBE_CONN}*{_ZH_PROBE_TARGET}"),
        re.compile(rf"(?:{_ZH_REGULATOR}|{_ZH_PROBE_GOV}){_ZH_PROBE_CONN}*{_ZH_PROBE_PREP}{_ZH_CLAUSE_CHAR}{{1,12}}?{_ZH_PROBE_CONN}*(?:{_ZH_PROBE_VERB}){_ZH_PROBE_TARGET}"),
        # (c) passive 遭／被 (+ optional agency) + 調查／搜索: 遭檢方調查、住處遭搜索、被美國商務部調查
        #     G3d: the agency may also be a full name ending in an institution suffix (遭美國聯邦貿易委員會調查)
        re.compile(
            rf"(?:遭|被)(?:到|受)?(?:[\u4e00-\u9fffA-Za-z]{{0,4}}?{_ZH_AGENCY}|{_ZH_CLAUSE_CHAR}{{1,12}}?{_ZH_INSTITUTION_SUFFIX})?"
            rf"{_ZH_PROBE_CONN}*{_ZH_PROBE_TARGET}"
        ),
        #     launch verbs + 調查: 展開調查、啟動反傾銷調查、立案調查、發動對該公司的調查
        #     G3d: the launcher must be clause start, an agency / government, or a passive marker,
        #     so 研究機構展開調查（a survey）does not count
        re.compile(
            rf"(?:^|[，。；,;：:！？!?\s「『（(]|{_ZH_AGENCY}|{_ZH_PROBE_GOV}|遭|被|對此|就此|針對此事)(?:{_ZH_PROBE_ADV})*"
            rf"(?:展開|啟動|立案|發動)了?(?:對{_ZH_CLAUSE_CHAR}{{1,12}}?的)?(?:全面|深入|正式|初步|獨立|相關|{_ZH_PROBE_MOD})?調查"
        ),
    ),
    "TYPE_C_MACRO_TARIFF": (
        _w(r"tariff(?:s)?"),
        _w(r"trade[\s-]+war(?:s)?|war(?:s)?"),
        _w(r"fed[\s-]+rate(?:s)?|rate[\s-]+hike(?:s)?|rate[\s-]+cut(?:s)?"),
        _w(r"recession(?:s|ary)?|geopolitical"),
        _w(r"currency[\s-]+(?:crisis|crash|shock|plunge|devaluation)"),
        re.compile(r"關稅|貿易戰|升息|降息|地緣政治|景氣衰退|經濟衰退|匯損"),
    ),
    "REVERSAL_CATALYST": (
        # English: explicit executive reinstatement / return phrases (NEVER bare "returns")
        _w(rf"return(?:s|ed|ing)?\s+as\s+(?:{_EN_ROLE})"),
        _w(rf"back\s+as\s+(?:{_EN_ROLE})"),
        _w(rf"(?:{_EN_ROLE})\s+return(?:s|ed|ing)?\s+(?:to\s+(?:helm|lead|office|role|board|post)|after\b)"),
        _w(r"reinstat(?:e|es|ed|ing|ement)"),
        # English: explicit lifting/revoking/dropping of bans, export-controls, sanctions, tariffs, or probes (passive & active voice)
        _w(r"(?:ban(?:s)?|export[\s-]+control(?:s)?|sanction(?:s)?|tariff(?:s)?|restriction(?:s)?)(?:\s+[a-z0-9'-]+){0,2}\s+(?:lifted|eased|revoked|dropped|waived|removed|suspended|reversed)"),
        _w(r"(?:lift|lifts|lifted|lifting|ease|eases|eased|easing|revoke|revokes|revoked|revoking|drop|drops|dropped|waive|waives|waived|remove|removes|removed|suspend|suspends|suspended|reverse|reverses|reversed)(?:\s+[a-z0-9'-]+){0,3}\s+(?:ban(?:s)?|export[\s-]+control(?:s)?|sanction(?:s)?|tariff(?:s)?|restriction(?:s)?)"),
        _w(r"(?:investigation|probe|antitrust\s+(?:case|suit|lawsuit|probe|investigation)|lawsuit)(?:\s+[a-z0-9'-]+){0,2}\s+(?:dropped|dismissed|closed|settled|ended)"),
        _w(r"(?:drop|drops|dropped|dismiss|dismisses|dismissed|close|closes|closed|end|ends|ended|settle|settles|settled)(?:\s+[a-z0-9'-]+){0,2}\s+(?:investigation|probe|antitrust\s+(?:case|suit|lawsuit|probe|investigation)|lawsuit)"),
        # Chinese: explicit event reversal phrases (NEVER bare "回歸")
        re.compile(rf"復職|官復原職|重掌|回任(?:執行長|董事長|副董事長|總經理|CEO)|{_ZH_ROLE}[^，。；\n]{{0,4}}(?:回歸|回任|復職)"),
        re.compile(r"解禁|撤銷禁令|解除(?:禁令|管制|制裁|出口管制)|豁免關稅|取消關稅|暫緩關稅"),
        re.compile(r"(?:禁令|禁售令|出口管制|管制|制裁|關稅)(?:已經|已|將|遭|獲得|獲|正式|宣布|同意|達成|全面|終於){0,2}(?:撤銷|撤除|撤回|解除|取消|暫緩|豁免|放寬|鬆綁)"),
        re.compile(r"(?:撤銷|撤除|撤回|解除|取消|暫緩|豁免|放寬|鬆綁)(?:對[^，。；、,;：:！？!?\s]{1,8}?的?)?(?:部分|相關|多項|全部|所有|對等|加徵|新增|額外|懲罰性)?(?:禁令|禁售令|出口管制|管制|制裁|關稅)"),
        re.compile(r"(?:調查|訴訟|官司|告訴|指控|反壟斷案)(?:已經|已|將|遭|獲得|獲|正式|宣布|同意|達成|全面|終於){0,2}(?:撤回|撤銷|撤案|不起訴|和解)"),
        re.compile(r"(?:撤回|撤銷|終止)(?:對[^，。；、,;：:！？!?\s]{1,8}?的?)?(?:反壟斷|反傾銷|反補貼)?(?:調查|訴訟|告訴|指控)"),
    ),
    "SECURITY_ADVISORY": (
        _w(r"(?:nsa|cisa|fbi|ncsc|gchq|national\s+security\s+agency|cybersecurity\s+and\s+infrastructure\s+security\s+agency)(?:\s+[a-z0-9'-]+){0,3}\s+(?:warn|warns|warned|warning|warnings|urge|urges|urged|urging|advisory|advisories|alert|alerts|directive|directives)"),
        _w(r"(?:warning|warnings|advisory|advisories|alert|alerts|directive|directives)\s+(?:from|by)\s+(?:the\s+)?(?:nsa|cisa|fbi|ncsc|gchq|national\s+security\s+agency|cybersecurity\s+and\s+infrastructure\s+security\s+agency)"),
        re.compile(r"(?:國家安全局|國安局|聯邦調查局|網路安全暨基礎設施安全局|資安署|(?<![A-Za-z0-9])(?i:nsa|cisa|fbi|ncsc|gchq)(?![A-Za-z0-9]))[^，。；、,;：:！？!?]{0,12}?(?:預警|警告|示警|警示|敦促|促請|呼籲|指引|警報|促(?![成銷進使]))"),
    ),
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

    # Detect whether the latest bar's close is missing (do NOT silently fall back to prior day)
    latest_close_missing = False
    missing_trade_date = "最新交易日"
    if raw_closes:
        tail_close = raw_closes[-1]
        if not (isinstance(tail_close, (int, float)) and tail_close > 0):
            latest_close_missing = True
            tail_idx = len(raw_closes) - 1
            if tail_idx < len(timestamps) and isinstance(timestamps[tail_idx], (int, float)):
                missing_trade_date = unix_ts_to_trade_date(timestamps[tail_idx], gmtoffset)

    bars: List[Tuple[Optional[float], float, float, float, float]] = []
    for idx, c in enumerate(raw_closes):
        if isinstance(c, (int, float)) and c > 0:
            ts = timestamps[idx] if idx < len(timestamps) and isinstance(timestamps[idx], (int, float)) else None
            o = raw_opens[idx] if idx < len(raw_opens) else None
            h = raw_highs[idx] if idx < len(raw_highs) else None
            v = raw_vols[idx] if idx < len(raw_vols) else None
            bars.append((
                float(ts) if ts is not None else None,
                float(o) if isinstance(o, (int, float)) and o > 0 else float(c),
                float(h) if isinstance(h, (int, float)) and h > 0 else float(c),
                float(c),
                float(v) if isinstance(v, (int, float)) and v > 0 else 0.0,
            ))

    if not bars:
        return TechnicalSnapshot(
            market=market, symbol=fallback_symbol, name=fallback_symbol,
            currency=str(meta.get("currency") or "USD"), trade_date="N/A", close=None,
            change_1d_pct=None, change_5d_pct=None, change_20d_pct=None,
            ma20=None, ma60=None, ma200=None, rsi14=None, drawdown_20d_pct=None,
            volume_ratio_20d=None, gap_pct=None, regime="UNAVAILABLE",
            signals=["收盤資料缺漏，無有效交易日數據"], error="No valid OHLCV bars",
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

    if latest_close_missing:
        signals.insert(0, f"最新交易日（{missing_trade_date}）收盤缺值，改以 {trade_date} 計算")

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
    """Match event shock / reversal phrases using whole-word & morphological patterns."""
    tags: List[str] = []
    text = _neutralise_zh_noun_use(text)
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


DEFAULT_MAX_NEWS = 4


def parse_google_news_rss(
    xml_text: str,
    query: str,
    max_items: int = DEFAULT_MAX_NEWS,
    max_age_days: int = 3,
    now_utc: Optional[datetime] = None,
) -> List[TrustedNewsItem]:
    """Parse Google News RSS with 3-day recency, source-only tier check, and sort-before-truncate."""
    ref_now = now_utc or utc_now()
    cutoff = ref_now - timedelta(days=max_age_days)
    root = ET.fromstring(xml_text)
    candidates: List[Tuple[datetime, TrustedNewsItem]] = []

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

        # 3. Strip trailing " - <Source>" before keyword scan so source names don't pollute tags
        clean_headline = title
        if source_name and clean_headline.endswith(f" - {source_name}"):
            clean_headline = clean_headline[: -(len(source_name) + 3)].strip()

        clean_lower = clean_headline.lower()
        if "stock price, news, quote and history" in clean_lower or "interactive stock chart" in clean_lower:
            continue
        if re.search(r'\b[A-Z]{1,6}\d{6}[CP]\d{8}\b', clean_headline):
            continue

        tags = detect_event_tags(clean_headline)
        candidates.append(
            (
                pub_dt,
                TrustedNewsItem(
                    query=query,
                    title=title,
                    source=source_name,
                    tier=tier,
                    published=pub_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    link=link,
                    event_tags=tags,
                ),
            )
        )

    # Sort ALL filtered items first (Tier-1 -> event-tagged -> newest), THEN truncate to max_items
    candidates.sort(
        key=lambda pair: (
            0 if pair[1].tier == "TIER_1" else 1,
            0 if pair[1].event_tags else 1,
            -pair[0].timestamp(),
        )
    )
    return [item for _, item in candidates[:max_items]]


def fetch_trusted_news(
    query: str,
    lang: str = "en",
    max_items: int = DEFAULT_MAX_NEWS,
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
        "## 二、近 3 日可信來源新聞事件雷達（僅比對來源欄 Tier-1 / Tier-2，整詞與片語比對｜供 Gemini Pro #1 判讀）",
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
    parser.add_argument("--max-news", type=int, default=DEFAULT_MAX_NEWS, help="Max trusted news items per query")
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
