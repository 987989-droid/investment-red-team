#!/usr/bin/env python3
"""Cross-market public quote fetcher CLI for Investment Red-Team.

Supports Taiwan stocks (tw), US stocks (us), ETFs (etf), and Crypto (crypto)
using Python standard library only (zero external packages, no API keys needed).
Every quote explicitly records its exchange/market trading date (`trade_date`).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional, Sequence

USER_AGENT = "investment-red-team-cli/0.2 (+https://github.com/987989-droid/investment-red-team)"

CRYPTO_ALIASES = {
    "btc": "bitcoin",
    "eth": "ethereum",
    "sol": "solana",
    "bnb": "binancecoin",
    "xrp": "ripple",
    "ada": "cardano",
    "doge": "dogecoin",
    "avax": "avalanche-2",
    "dot": "polkadot",
    "link": "chainlink",
    "sui": "sui",
    "usdt": "tether",
    "usdc": "usd-coin",
}

BINANCE_SYMBOLS = {
    "bitcoin": "BTCUSDT",
    "ethereum": "ETHUSDT",
    "solana": "SOLUSDT",
    "binancecoin": "BNBUSDT",
    "ripple": "XRPUSDT",
    "cardano": "ADAUSDT",
    "dogecoin": "DOGEUSDT",
    "avalanche-2": "AVAXUSDT",
    "polkadot": "DOTUSDT",
    "chainlink": "LINKUSDT",
    "sui": "SUIUSDT",
}


@dataclass
class QuoteResult:
    market: str
    symbol: str
    name: str
    price: Optional[float]
    change_pct: Optional[float]
    currency: str
    trade_date: str
    source: str
    timestamp_utc: str
    error: Optional[str] = None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unix_ts_to_trade_date(ts: Optional[object], gmtoffset: Optional[object] = 0) -> str:
    if not isinstance(ts, (int, float)) or ts <= 0:
        return "N/A"
    offset_sec = int(gmtoffset) if isinstance(gmtoffset, (int, float)) else 0
    tz = timezone(timedelta(seconds=offset_sec))
    return datetime.fromtimestamp(float(ts), tz=tz).strftime("%Y-%m-%d")


def parse_symbol_list(values: Optional[Sequence[str]]) -> List[str]:
    if not values:
        return []
    result: List[str] = []
    for item in values:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                result.append(cleaned)
    return result


def normalize_tw_symbol(raw: str) -> str:
    s = raw.strip().upper()
    if s.endswith(".TW") or s.endswith(".TWO"):
        return s
    return f"{s}.TW"


def normalize_etf_symbol(raw: str) -> str:
    s = raw.strip().upper()
    if s.isdigit() and len(s) >= 4:
        return f"{s}.TW"
    if s.startswith("00") and not (s.endswith(".TW") or s.endswith(".TWO")):
        return f"{s}.TW"
    return s


def normalize_crypto_id(raw: str) -> str:
    key = raw.strip().lower()
    return CRYPTO_ALIASES.get(key, key)


def http_get_json(url: str, timeout: float = 10.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)


def http_get_text(url: str, timeout: float = 10.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_yahoo_chart_payload(payload: dict, market: str, fallback_symbol: str) -> QuoteResult:
    chart = payload.get("chart") or {}
    results = chart.get("result") or []
    if not results:
        err = (chart.get("error") or {}).get("description") or "No chart result returned"
        return QuoteResult(
            market=market,
            symbol=fallback_symbol,
            name=fallback_symbol,
            price=None,
            change_pct=None,
            currency="N/A",
            trade_date="N/A",
            source="yahoo-chart",
            timestamp_utc=utc_now_iso(),
            error=err,
        )

    res0 = results[0]
    meta = res0.get("meta") or {}
    gmtoffset = meta.get("gmtoffset", 0)
    timestamps = res0.get("timestamp") or []
    quote_block = ((res0.get("indicators") or {}).get("quote") or [{}])[0]
    raw_closes = quote_block.get("close") or []

    # Collect valid (timestamp, close) daily bars and detect trailing missing close
    valid_bars: List[tuple[Optional[float], float]] = []
    latest_close_missing = False
    missing_trade_date = "最新交易日"
    if raw_closes:
        tail_val = raw_closes[-1]
        if not (isinstance(tail_val, (int, float)) and tail_val > 0):
            latest_close_missing = True
            tail_idx = len(raw_closes) - 1
            if tail_idx < len(timestamps) and isinstance(timestamps[tail_idx], (int, float)):
                missing_trade_date = unix_ts_to_trade_date(timestamps[tail_idx], gmtoffset)
        for idx, c in enumerate(raw_closes):
            if isinstance(c, (int, float)) and c > 0:
                ts = timestamps[idx] if idx < len(timestamps) and isinstance(timestamps[idx], (int, float)) else None
                valid_bars.append((float(ts) if ts is not None else None, float(c)))

    price: Optional[float] = None
    change_pct: Optional[float] = None
    error_msg: Optional[str] = None
    raw_ts: Optional[object] = None

    if valid_bars:
        # G5: Always compute 1-day change from the last two valid daily closes (not multi-day chartPreviousClose)
        raw_ts, latest_close = valid_bars[-1]
        price = round(latest_close, 4)
        if len(valid_bars) >= 2:
            prev_close = valid_bars[-2][1]
            if prev_close:
                change_pct = round(((latest_close - prev_close) / prev_close) * 100.0, 2)
        elif isinstance(meta.get("previousClose"), (int, float)) and meta["previousClose"]:
            prev_close = float(meta["previousClose"])
            change_pct = round(((latest_close - prev_close) / prev_close) * 100.0, 2)
    else:
        # Fallback when payload contains meta only without OHLCV series
        meta_price = meta.get("regularMarketPrice")
        price = round(float(meta_price), 4) if isinstance(meta_price, (int, float)) else None
        prev_close = meta.get("previousClose") or meta.get("chartPreviousClose")
        if price is not None and isinstance(prev_close, (int, float)) and prev_close:
            change_pct = round(((price - float(prev_close)) / float(prev_close)) * 100.0, 2)
        raw_ts = meta.get("regularMarketTime")

    if raw_ts is None:
        raw_ts = meta.get("regularMarketTime")
    trade_date = unix_ts_to_trade_date(raw_ts, gmtoffset)

    if latest_close_missing:
        error_msg = f"最新交易日（{missing_trade_date}）收盤資料缺漏，暫顯示 {trade_date}"

    return QuoteResult(
        market=market,
        symbol=str(meta.get("symbol") or fallback_symbol),
        name=str(meta.get("shortName") or meta.get("longName") or fallback_symbol),
        price=price,
        change_pct=change_pct,
        currency=str(meta.get("currency") or "USD"),
        trade_date=trade_date,
        source="yahoo-chart",
        timestamp_utc=utc_now_iso(),
        error=error_msg,
    )


def fetch_yahoo_quote(symbol: str, market: str, timeout: float = 10.0) -> QuoteResult:
    encoded = urllib.parse.quote(symbol, safe="")
    url = f"https://query1.finance.yahoo.com/v8/finance/chart/{encoded}?interval=1d&range=5d"
    payload = http_get_json(url, timeout=timeout)
    return parse_yahoo_chart_payload(payload, market=market, fallback_symbol=symbol)


def fetch_twse_fallback(symbol: str, market: str, timeout: float = 10.0) -> QuoteResult:
    code = symbol.split(".")[0]
    prefix = "otc" if symbol.endswith(".TWO") else "tse"
    url = f"https://mis.twse.com.tw/stock/api/getStockInfo.jsp?ex_ch={prefix}_{code}.tw&json=1&delay=0"
    payload = http_get_json(url, timeout=timeout)
    items = payload.get("msgArray") or []
    if not items:
        raise ValueError("Empty TWSE response")
    item = items[0]
    raw_price = str(item.get("z") or "").strip()
    prev_close_raw = str(item.get("y") or "").strip()

    # G7: Never substitute yesterday's close (y) as current trade price when z is missing, '-', or <= 0
    price: Optional[float] = None
    if raw_price and raw_price != "-":
        try:
            parsed_z = float(raw_price)
            if parsed_z > 0:
                price = parsed_z
        except ValueError:
            price = None
    prev_close: Optional[float] = None
    if prev_close_raw and prev_close_raw != "-":
        try:
            parsed_y = float(prev_close_raw)
            if parsed_y > 0:
                prev_close = parsed_y
        except ValueError:
            prev_close = None
    change_pct = None
    error_msg: Optional[str] = None
    if price is not None and prev_close:
        change_pct = round(((price - prev_close) / prev_close) * 100.0, 2)
    elif price is None:
        error_msg = "TWSE 當日無成交價（z 缺值），未以昨收替代"

    raw_d = str(item.get("d") or "").strip()
    trade_date = f"{raw_d[:4]}-{raw_d[4:6]}-{raw_d[6:8]}" if len(raw_d) == 8 and raw_d.isdigit() else "N/A"

    return QuoteResult(
        market=market,
        symbol=symbol,
        name=str(item.get("n") or symbol),
        price=round(price, 4) if price is not None else None,
        change_pct=change_pct,
        currency="TWD",
        trade_date=trade_date,
        source="twse-mis",
        timestamp_utc=utc_now_iso(),
        error=error_msg,
    )


def fetch_stooq_fallback(symbol: str, market: str, timeout: float = 10.0) -> QuoteResult:
    stooq_sym = symbol.lower() if "." in symbol else f"{symbol.lower()}.us"
    url = f"https://stooq.com/q/l/?s={urllib.parse.quote(stooq_sym)}&f=sd2t2ohlcv&h&e=csv"
    text = http_get_text(url, timeout=timeout)
    reader = csv.DictReader(io.StringIO(text))
    row = next(reader, None)
    if not row or not row.get("Close") or row["Close"] == "N/D":
        raise ValueError("No Stooq quote data")
    close_val = float(row["Close"])
    open_val = float(row["Open"]) if row.get("Open") and row["Open"] != "N/D" else None
    change_pct = round(((close_val - open_val) / open_val) * 100.0, 2) if open_val else None
    raw_date = str(row.get("Date") or "").strip()
    trade_date = raw_date if raw_date and raw_date != "N/D" else "N/A"
    return QuoteResult(
        market=market,
        symbol=symbol.upper(),
        name=symbol.upper(),
        price=round(close_val, 4),
        change_pct=change_pct,
        currency="USD",
        trade_date=trade_date,
        source="stooq",
        timestamp_utc=utc_now_iso(),
    )


def fetch_crypto_quotes(raw_ids: Sequence[str], timeout: float = 10.0) -> List[QuoteResult]:
    if not raw_ids:
        return []
    ids = [normalize_crypto_id(x) for x in raw_ids]
    joined = urllib.parse.quote(",".join(ids))
    url = (
        f"https://api.coingecko.com/api/v3/simple/price"
        f"?ids={joined}&vs_currencies=usd&include_24hr_change=true&include_last_updated_at=true"
    )
    results: List[QuoteResult] = []
    try:
        payload = http_get_json(url, timeout=timeout)
        now_iso = utc_now_iso()
        for cid in ids:
            entry = payload.get(cid)
            if isinstance(entry, dict) and "usd" in entry:
                chg = entry.get("usd_24h_change")
                updated_ts = entry.get("last_updated_at")
                t_date = unix_ts_to_trade_date(updated_ts, 0) if updated_ts else now_iso[:10]
                results.append(
                    QuoteResult(
                        market="crypto",
                        symbol=cid.upper(),
                        name=cid,
                        price=round(float(entry["usd"]), 6),
                        change_pct=round(float(chg), 2) if isinstance(chg, (int, float)) else None,
                        currency="USD",
                        trade_date=t_date,
                        source="coingecko",
                        timestamp_utc=now_iso,
                    )
                )
            else:
                results.append(_fetch_binance_fallback(cid, timeout=timeout))
        return results
    except Exception:
        return [_fetch_binance_fallback(cid, timeout=timeout) for cid in ids]


def _fetch_binance_fallback(cid: str, timeout: float = 10.0) -> QuoteResult:
    pair = BINANCE_SYMBOLS.get(cid, f"{cid.upper()}USDT")
    url = f"https://api.binance.com/api/v3/ticker/24hr?symbol={urllib.parse.quote(pair)}"
    now_iso = utc_now_iso()
    try:
        payload = http_get_json(url, timeout=timeout)
        price = float(payload["lastPrice"])
        chg = float(payload["priceChangePercent"])
        close_ms = payload.get("closeTime")
        t_date = unix_ts_to_trade_date(float(close_ms) / 1000.0, 0) if isinstance(close_ms, (int, float)) else now_iso[:10]
        return QuoteResult(
            market="crypto",
            symbol=cid.upper(),
            name=pair,
            price=round(price, 6),
            change_pct=round(chg, 2),
            currency="USD",
            trade_date=t_date,
            source="binance",
            timestamp_utc=now_iso,
        )
    except Exception as exc:
        return QuoteResult(
            market="crypto",
            symbol=cid.upper(),
            name=cid,
            price=None,
            change_pct=None,
            currency="USD",
            trade_date="N/A",
            source="crypto-fallback",
            timestamp_utc=now_iso,
            error=str(exc),
        )


def fetch_equity_quote(symbol: str, market: str, timeout: float = 10.0) -> QuoteResult:
    try:
        res = fetch_yahoo_quote(symbol, market=market, timeout=timeout)
        if res.price is not None:
            return res
    except Exception as yahoo_exc:
        last_err = str(yahoo_exc)
    else:
        last_err = res.error or "Yahoo returned empty price"

    try:
        if symbol.endswith(".TW") or symbol.endswith(".TWO"):
            return fetch_twse_fallback(symbol, market=market, timeout=timeout)
        return fetch_stooq_fallback(symbol, market=market, timeout=timeout)
    except Exception as fallback_exc:
        return QuoteResult(
            market=market,
            symbol=symbol,
            name=symbol,
            price=None,
            change_pct=None,
            currency="TWD" if symbol.endswith((".TW", ".TWO")) else "USD",
            trade_date="N/A",
            source="unavailable",
            timestamp_utc=utc_now_iso(),
            error=f"primary={last_err}; fallback={fallback_exc}",
        )


def generate_mock_quotes(
    tw: Sequence[str],
    us: Sequence[str],
    etf: Sequence[str],
    crypto: Sequence[str],
) -> List[QuoteResult]:
    """Deterministic offline quote fixtures with explicit trading dates."""
    now = utc_now_iso()
    mock_date = now[:10]
    mock_prices = {
        "2330.TW": ("TSMC (Mock)", 980.0, 1.24, "TWD"),
        "2454.TW": ("MediaTek (Mock)", 1280.0, -0.78, "TWD"),
        "NVDA": ("NVIDIA Corp (Mock)", 135.4, 2.15, "USD"),
        "AAPL": ("Apple Inc (Mock)", 228.1, 0.45, "USD"),
        "VOO": ("Vanguard S&P 500 ETF (Mock)", 538.6, 0.62, "USD"),
        "0050.TW": ("Yuanta Taiwan Top 50 (Mock)", 188.5, 0.91, "TWD"),
        "BITCOIN": ("bitcoin (Mock)", 89500.0, 3.12, "USD"),
        "ETHEREUM": ("ethereum (Mock)", 3120.5, -1.05, "USD"),
    }
    results: List[QuoteResult] = []
    for raw in tw:
        sym = normalize_tw_symbol(raw)
        name, price, chg, ccy = mock_prices.get(sym, (f"{sym} (Mock)", 100.0, 0.5, "TWD"))
        results.append(QuoteResult("tw", sym, name, price, chg, ccy, mock_date, "mock", now))
    for raw in us:
        sym = raw.strip().upper()
        name, price, chg, ccy = mock_prices.get(sym, (f"{sym} (Mock)", 150.0, 1.1, "USD"))
        results.append(QuoteResult("us", sym, name, price, chg, ccy, mock_date, "mock", now))
    for raw in etf:
        sym = normalize_etf_symbol(raw)
        default_ccy = "TWD" if sym.endswith((".TW", ".TWO")) else "USD"
        name, price, chg, ccy = mock_prices.get(sym, (f"{sym} (Mock)", 120.0, 0.35, default_ccy))
        results.append(QuoteResult("etf", sym, name, price, chg, ccy, mock_date, "mock", now))
    for raw in crypto:
        cid = normalize_crypto_id(raw)
        sym = cid.upper()
        name, price, chg, ccy = mock_prices.get(sym, (f"{cid} (Mock)", 10.25, -2.4, "USD"))
        results.append(QuoteResult("crypto", sym, name, price, chg, ccy, mock_date, "mock", now))
    return results


def format_price(price: Optional[float]) -> str:
    if price is None:
        return "N/A"
    if price >= 100:
        return f"{price:,.2f}"
    if price >= 1:
        return f"{price:,.4f}".rstrip("0").rstrip(".")
    return f"{price:.6f}".rstrip("0").rstrip(".")


def format_change(change_pct: Optional[float]) -> str:
    if change_pct is None:
        return "N/A"
    sign = "+" if change_pct > 0 else ""
    return f"{sign}{change_pct:.2f}%"


def render_table(quotes: Iterable[QuoteResult]) -> str:
    rows = list(quotes)
    headers = ["Market", "Symbol", "Trade Date", "Price", "Change", "CCY", "Source", "Status"]
    data = [
        [
            q.market,
            q.symbol,
            q.trade_date,
            format_price(q.price),
            format_change(q.change_pct),
            q.currency,
            q.source,
            "OK" if not q.error else (f"ERR: {q.error[:40]}" if q.price is None else f"WARN: {q.error[:40]}"),
        ]
        for q in rows
    ]
    widths = [max(len(headers[i]), *(len(r[i]) for r in data)) if data else len(headers[i]) for i in range(len(headers))]
    sep = "-+-".join("-" * w for w in widths)
    lines = [
        " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))),
        sep,
    ]
    for r in data:
        lines.append(" | ".join(r[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def render_markdown(quotes: Iterable[QuoteResult]) -> str:
    rows = list(quotes)
    ts = rows[0].timestamp_utc if rows else utc_now_iso()
    lines = [
        f"### 公開市場報價快照（UTC: `{ts}`）",
        "",
        "| Market | Symbol | Name | 交易日 | Price | 24h / 1d Change | Currency | Source |",
        "| :--- | :--- | :--- | :---: | ---: | ---: | :---: | :--- |",
    ]
    for q in rows:
        if q.price is None:
            status = f"Error (`{q.error or 'no price'}`)"
        elif q.error:
            status = f"{format_price(q.price)} ⚠ (`{q.error}`)"
        else:
            status = format_price(q.price)
        lines.append(
            f"| `{q.market}` | **{q.symbol}** | {q.name} | `{q.trade_date}` | {status} | {format_change(q.change_pct)} | {q.currency} | `{q.source}` |"
        )
    return "\n".join(lines)


def render_json(quotes: Iterable[QuoteResult]) -> str:
    return json.dumps([asdict(q) for q in quotes], ensure_ascii=False, indent=2)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="irt-quote",
        description="Fetch public market quotes with explicit trading dates across TW, US, ETF, and Crypto.",
    )
    parser.add_argument("--tw", action="append", help="Taiwan stock ticker(s), comma-separated (e.g. 2330,2454)")
    parser.add_argument("--us", action="append", help="US stock ticker(s), comma-separated (e.g. NVDA,MSFT)")
    parser.add_argument("--etf", action="append", help="ETF ticker(s), comma-separated (e.g. 0050.TW,VOO,QQQ)")
    parser.add_argument("--crypto", action="append", help="Crypto id/symbol(s), comma-separated (e.g. bitcoin,eth,sol)")
    parser.add_argument("--format", choices=("table", "markdown", "json"), default="table", help="Output format")
    parser.add_argument("--out", help="Optional path to write output")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds")
    parser.add_argument("--mock", action="store_true", help="Return deterministic offline mock quotes")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    tw_list = parse_symbol_list(args.tw)
    us_list = parse_symbol_list(args.us)
    etf_list = parse_symbol_list(args.etf)
    crypto_list = parse_symbol_list(args.crypto)

    if not any((tw_list, us_list, etf_list, crypto_list)):
        parser.error("Provide at least one ticker via --tw, --us, --etf, or --crypto.")

    if args.mock:
        quotes = generate_mock_quotes(tw_list, us_list, etf_list, crypto_list)
    else:
        quotes = []
        for raw in tw_list:
            quotes.append(fetch_equity_quote(normalize_tw_symbol(raw), market="tw", timeout=args.timeout))
        for raw in us_list:
            quotes.append(fetch_equity_quote(raw.strip().upper(), market="us", timeout=args.timeout))
        for raw in etf_list:
            quotes.append(fetch_equity_quote(normalize_etf_symbol(raw), market="etf", timeout=args.timeout))
        if crypto_list:
            quotes.extend(fetch_crypto_quotes(crypto_list, timeout=args.timeout))

    if args.format == "json":
        output = render_json(quotes)
    elif args.format == "markdown":
        output = render_markdown(quotes)
    else:
        output = render_table(quotes)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(output + "\n")
    else:
        print(output)

    # Exit 1 only when a quote has no usable price; a stale-but-valid price
    # (e.g. latest daily close missing) is a warning, not a failure.
    has_error = any(q.price is None for q in quotes)
    return 1 if has_error else 0


if __name__ == "__main__":
    sys.exit(main())
