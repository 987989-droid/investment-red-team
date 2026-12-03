/**
 * Investment Red-Team v2 — Google Apps Script 可信新聞突發事件監控小程式（完全免費）
 *
 * 與 cli/market_intel.py 完全對齊之規則（G1–G4 & G9）：
 * 1. 新聞限 3 天內（MAX_AGE_DAYS = 3），逾時或無日期直接忽略。
 * 2. 只比對 RSS `<source>` 來源欄（絕不拿新聞標題比對媒體白名單）。
 * 3. 關鍵字與片語對齊 G1–G3：
 *    - G1：僅明確事件反轉片語（returns as CEO、reinstated、解禁、撤銷禁令等）才判反轉，單詞 returns／回歸不觸發。
 *    - G2：單詞 CEO／董事長／執行長不觸發衝擊，須同時搭配異動動詞（辭職、停職、復職、撤換等）。
 *    - G3：支援詞形變化與連字號（export-control、investigating、recalls）及檢調／搜索／約談。
 *    - G2c：英文職稱與動詞間容許逗號、括號與年齡／數字（CFO, 58, retires）；中文同一分句內（不跨 ，。；）12 字內。
 *    - G3c：中文「調查」「搜索」只認白名單結構：(a) 固定複合詞（調查局、搜索票、反傾銷調查）；
 *      (b) 執法或監管機關為主詞；(c) 遭／被＋調查／搜索，或 展開／啟動／立案／發動＋調查。
 *    - G3d：調查／搜索 當名詞或統計用語（調查顯示、調查機構、被搜索次數）先中和再判；展開／啟動＋調查 的發起者
 *      須為分句開頭、機關／政府或被動標記；遭／被 後可接以委員會、管理局、部、署等結尾的機關全名。
 * 4. G4：先對全部新聞完成過濾與排序（Tier-1 -> 命中事件 -> 最新），最後才截量。
 * 5. 僅提供客觀事件與風險摘要，不輸出買賣行動指令。
 *
 * 測試方法：
 * - 方式 A（Google Apps Script 編輯器）：上方函式下拉選單選擇 `testRulesLocally` -> 點「執行」，確認日誌輸出全部 PASS。
 * - 方式 B（本機 Node.js 離線驗證）：
 *     node -e 'const fs=require("fs"); eval(fs.readFileSync("integrations/google_apps_script_news_watcher.gs","utf8")); testRulesLocally();'
 */

const CONFIG = {
  ROOT_FOLDER_NAME: "Investment-Red-Team-Hub",
  INBOX_SUBFOLDER_NAME: "00_Inbox_Context",
  ALERT_EMAIL: "",
  MAX_AGE_DAYS: 3,
  MAX_ITEMS_PER_QUERY: 6,

  WATCHLIST: [
    { query: "NVDA stock", lang: "en", label: "NVDA（AI 龍頭）", spilloverTW: "2330, 2382, 3231, 2317" },
    { query: "TSMC OR 2330 台股", lang: "zh-TW", label: "台積電 (2330)", spilloverTW: "2330, 3711" },
    { query: "Apple AAPL stock", lang: "en", label: "AAPL", spilloverTW: "2330, 2317, 3008" },
    { query: "台股 半導體 關稅 OR 禁令", lang: "zh-TW", label: "台股系統風險", spilloverTW: "0050, 2330" }
  ],

  // 僅比對 RSS <source> 欄位
  TIER1_SOURCES: [
    "reuters", "bloomberg", "wall street journal", "wsj", "financial times",
    "associated press", "ap news", "sec.gov", "pr newswire", "business wire", "中央社", "cna", "公開資訊觀測站"
  ],
  TIER2_SOURCES: [
    "cnbc", "yahoo finance", "marketwatch", "barron's", "barrons", "nikkei",
    "經濟日報", "工商時報", "鉅亨網", "cnyes", "moneydj", "科技新報",
    "investing.com", "財訊", "商業周刊", "數位時代"
  ]
};

function asciiWordRe_(expr) {
  return new RegExp(`(?:^|[^A-Za-z0-9])(?:${expr})(?:$|[^A-Za-z0-9])`, "i");
}

const EN_ROLE =
  "ceo|cfo|coo|cto|chief[\\s-]+(?:executive|financial|operating|technology)(?:[\\s-]+officer)?" +
  "|chair(?:man|woman|person)?|president|founder|co[\\s-]?founder|director|executive|leadership|board";
const EN_TRANSITION =
  "resign(?:s|ed|ing|ations?)?|quit(?:s|ting)?|retir(?:e|es|ed|ing|ement)" +
  "|step(?:s|ped|ping)?[\\s-]+(?:down|aside)|oust(?:s|ed|ing|er)?" +
  "|fire(?:s|d|ing)?|dismiss(?:es|ed|ing|al)?|suspend(?:s|ed|ing|sion)?" +
  "|remov(?:e|es|ed|ing|al)|replac(?:e|es|ed|ing|ement)|depart(?:s|ed|ing|ure)?" +
  "|exit(?:s|ed|ing)?|reinstat(?:e|es|ed|ing|ement)|shake[\\s-]?up|overhaul" +
  "|succession|successor|turmoil|drama|infighting|proxy[\\s-]+fight";
// G2c: 職稱與動詞之間容許逗號、括號、破折號與年齡／數字等短詞（CFO, 58, retires）
const EN_SEP = "[\\s,;:()\\[\\]\\u2013\\u2014]+";
const EN_WORD_GAP = `(?:['\\u2019]?s)?(?:${EN_SEP}[a-z0-9'\\u2019$&.%-]+){0,5}${EN_SEP}`;
const ZH_ROLE = "(?:執行長|董事長|副董事長|總裁|副總裁|總經理|財務長|營運長|技術長|創辦人|獨董|獨立董事|董事會|高層|CEO|CFO)";
const ZH_TRANSITION_UNAMBIGUOUS =
  "辭職|請辭|閃辭|辭任|去職|下台|停職|撤換|解職|解任|免職|逼宮|換帥|內鬥|經營權之爭|卸任|復職|官復原職|回任";
// 同一分句內的單一字元（不跨 ，。； 及其半形／驚嘆號）
const ZH_CLAUSE_CHAR = "[^，。；,;！？!?\\n]";

// G3c：中文「調查」「搜索」改用白名單結構（不再使用 lookahead／lookbehind 排除字清單）
const ZH_ENFORCER =
  "檢調|檢警|檢方|檢察官|檢察署|地檢署|高檢署|特偵組|調查局|調查站|調查處|調查官|廉政署|警方|警察|刑事局" +
  "|法務部|司法部|SEC|DOJ|FBI|FTC";
const ZH_REGULATOR =
  "金管會|證期局|銀行局|保險局|檢查局|公平會|證交所|櫃買中心|國稅局|海關|主管機關|監管機關|監管機構|監管單位" +
  "|監理機關|執法機關|執法單位|商務部|證監會|證券交易委員會|市場監管總局|市監總局|反壟斷機構|競爭主管機關" +
  "|歐盟執委會|歐盟委員會|歐盟|美方|貿易代表署|USTR|國際貿易委員會";
const ZH_AGENCY = `(?:${ZH_ENFORCER}|${ZH_REGULATOR})`;
const ZH_PROBE_ADV =
  "已經|已|正在|正|將會|將|也|亦|再度|再次|再|首度|首次|隨即|立即|主動|持續|全面|深入|擴大|大舉|連夜|同步|聯手" +
  "|日前|近日|稍早|今天|今日|今|昨天|昨日|昨|上週|本週|目前|隨後|分頭|兵分[多兩二三四五六七八九十數0-9]+路";
const ZH_PROBE_VERB = "展開|啟動|立案|發動|介入|進行|著手|開始|宣布|宣佈|決定|重啟|正式|依法";
const ZH_PROBE_CONN = `(?:${ZH_PROBE_ADV}|${ZH_PROBE_VERB})`;
const ZH_PROBE_PREP = "(?:對|針對|就|赴|前往|到|至|進入|直搗)";
const ZH_PROBE_MOD =
  "刑事|司法|行政|內部|專案|懲戒|反傾銷|反補貼|反壟斷|反托拉斯|雙反|301|337|232|國安|舞弊|弊案|內線交易|不法|違規" +
  "|貪汙|貪污|洗錢";
const ZH_PROBE_TARGET = "(?:調查|搜索)";
// G3d：可作為 展開／啟動／立案／發動＋調查 主詞的政府與監督單位
const ZH_PROBE_GOV =
  "美國|中國|中方|陸方|日本|韓國|英國|德國|法國|印度|歐洲|我國|政府|當局|官方|國會|參議院|眾議院|董事會|審計委員會";
// G3d：遭／被 後面機關全名的通用字尾（遭美國聯邦貿易委員會調查）
const ZH_INSTITUTION_SUFFIX = "(?:委員會|管理局|交易所|機關|法院|政府|當局|部|署|局|廳|院)";
// G3d：調查／搜索 當名詞或統計用語時先中和（前處理；TYPE_B 規則本身仍不用 lookaround）
const ZH_SURVEY_NOUN_USE = new RegExp(
  "調查((?:報告|結果)?(?:顯示|指出)|數據|統計|機構|樣本|問卷" +
  "|(?:者|對象)(?:中|多數|普遍|約|近|逾|超過|[0-9０-９一二三四五六七八九十百千兩半]))", "g");
const ZH_SEARCH_NOUN_USE = new RegExp(
  "搜索(的?(?:次數|頻率|頻次|量|排名|熱度|趨勢|引擎|關鍵字|關鍵詞|字詞|指數|結果|最多|最高|最頻繁))", "g");
const ZH_NEUTRAL_MARK = "〓";

function neutraliseZhNounUse_(text) {
  return String(text)
    .replace(ZH_SURVEY_NOUN_USE, ZH_NEUTRAL_MARK + "$1")
    .replace(ZH_SEARCH_NOUN_USE, ZH_NEUTRAL_MARK + "$1");
}

const EVENT_PATTERNS = {
  TYPE_A_GOVERNANCE: [
    asciiWordRe_("resign(?:s|ed|ing|ations?)|step(?:s|ped|ping)?[\\s-]+down|oust(?:s|ed|ing|er)?|reinstat(?:e|es|ed|ing|ement)|proxy[\\s-]+fight|boardroom[\\s-]+battle"),
    asciiWordRe_(`(?:${EN_ROLE})${EN_WORD_GAP}(?:${EN_TRANSITION})`),
    asciiWordRe_(`(?:${EN_TRANSITION})${EN_WORD_GAP}(?:${EN_ROLE})`),
    asciiWordRe_(`(?:${EN_ROLE})\\s+return(?:s|ed|ing)?\\s+(?:as\\s+(?:${EN_ROLE})|to\\s+(?:helm|lead|office|role|board|post)|after\\b)`),
    asciiWordRe_(`return(?:s|ed|ing)?\\s+as\\s+(?:${EN_ROLE})`),
    new RegExp(`(?:${ZH_TRANSITION_UNAMBIGUOUS})`),
    new RegExp(`${ZH_ROLE}${ZH_CLAUSE_CHAR}{0,12}(?:退休|離職|交棒|辭任)`),
    new RegExp(`(?:辭任|交棒)[^，。；\\n]{0,4}${ZH_ROLE}`),
    new RegExp(`${ZH_ROLE}[^，。；\\n]{0,4}(?:回歸|重掌)`)
  ],
  TYPE_B_FUNDAMENTAL_SHOCK: [
    asciiWordRe_("ban(?:s|ned|ning)?"),
    asciiWordRe_("export[\\s-]+control(?:s|led|ling)?"),
    asciiWordRe_("sanction(?:s|ed|ing)?"),
    asciiWordRe_("anti[\\s-]?trust"),
    asciiWordRe_("investigat(?:e|es|ed|ing|ion|ions)"),
    asciiWordRe_("(?:sec|doj|ftc|regulator(?:s|y)?|antitrust|criminal|fraud|federal|government|authorities|us|eu|china)\\s+prob(?:e|es|ed|ing)"),
    asciiWordRe_("prob(?:e|es|ed|ing)\\s+(?:into|over)"),
    asciiWordRe_("subpoena(?:s|ed|ing)?|indict(?:s|ed|ing|ment|ments)?"),
    asciiWordRe_("guidance[\\s-]+cut(?:s)?|order[\\s-]+cut(?:s)?"),
    asciiWordRe_("(?:cut|cuts|cutting|slash|slashes|slashed|slashing|lower|lowers|lowered|lowering|trim|trims|trimmed|trimming)(?:\\s+[a-z0-9'-]+){0,2}\\s+(?:guidance|outlook|forecast|forecasts|orders?)"),
    asciiWordRe_("recall(?:s|ed|ing)?"),
    asciiWordRe_("layoff(?:s)?|lay[\\s-]+off(?:s)?|laid[\\s-]+off"),
    asciiWordRe_("debt[\\s-]+default|bond[\\s-]+default|bankrupt(?:cy)?|insolven(?:cy|t)|delist(?:s|ed|ing)?"),
    /禁令|制裁|出口管制|砍單|掉單|下修財測|財測下修|反壟斷|召回|檢調|約談|起訴|羈押|交保|掏空|假帳|財報不實|違約|下市|裁員/,
    // G3c (a) 固定複合詞
    new RegExp(`調查局|調查官|調查站|調查處|搜索票|搜索令|搜索扣押|突擊搜索|大動作搜索|兵分[多兩二三四五六七八九十數0-9]+路搜索|(?:${ZH_PROBE_MOD})調查`),
    // G3c (b) 執法或監管機關為主詞
    new RegExp(`${ZH_AGENCY}${ZH_PROBE_CONN}*${ZH_PROBE_TARGET}`),
    new RegExp(`(?:${ZH_ENFORCER})${ZH_PROBE_CONN}*${ZH_PROBE_PREP}${ZH_CLAUSE_CHAR}{1,12}?${ZH_PROBE_CONN}*${ZH_PROBE_TARGET}`),
    new RegExp(`(?:${ZH_REGULATOR}|${ZH_PROBE_GOV})${ZH_PROBE_CONN}*${ZH_PROBE_PREP}${ZH_CLAUSE_CHAR}{1,12}?${ZH_PROBE_CONN}*(?:${ZH_PROBE_VERB})${ZH_PROBE_TARGET}`),
    // G3c (c) 遭／被＋調查／搜索；展開／啟動／立案／發動＋調查
    // G3d：機關全名以通用字尾結尾亦可（遭美國聯邦貿易委員會調查）
    new RegExp(`(?:遭|被)(?:到|受)?(?:[\\u4e00-\\u9fffA-Za-z]{0,4}?${ZH_AGENCY}|${ZH_CLAUSE_CHAR}{1,12}?${ZH_INSTITUTION_SUFFIX})?${ZH_PROBE_CONN}*${ZH_PROBE_TARGET}`),
    // G3d：發起者須為分句開頭、機關／政府或被動標記（研究機構展開調查 不算）
    new RegExp(`(?:^|[，。；,;：:！？!?\\s「『（(]|${ZH_AGENCY}|${ZH_PROBE_GOV}|遭|被|對此|就此|針對此事)(?:${ZH_PROBE_ADV})*(?:展開|啟動|立案|發動)了?(?:對${ZH_CLAUSE_CHAR}{1,12}?的)?(?:全面|深入|正式|初步|獨立|相關|${ZH_PROBE_MOD})?調查`)
  ],
  TYPE_C_MACRO_TARIFF: [
    asciiWordRe_("tariff(?:s)?"),
    asciiWordRe_("trade[\\s-]+war(?:s)?|war(?:s)?"),
    asciiWordRe_("fed[\\s-]+rate(?:s)?|rate[\\s-]+hike(?:s)?|rate[\\s-]+cut(?:s)?"),
    asciiWordRe_("recession(?:s|ary)?|geopolitical"),
    asciiWordRe_("currency[\\s-]+(?:crisis|crash|shock|plunge|devaluation)"),
    /關稅|貿易戰|升息|降息|地緣政治|景氣衰退|經濟衰退|匯損/
  ],
  REVERSAL_CATALYST: [
    asciiWordRe_(`return(?:s|ed|ing)?\\s+as\\s+(?:${EN_ROLE})`),
    asciiWordRe_(`back\\s+as\\s+(?:${EN_ROLE})`),
    asciiWordRe_(`(?:${EN_ROLE})\\s+return(?:s|ed|ing)?\\s+(?:to\\s+(?:helm|lead|office|role|board|post)|after\\b)`),
    asciiWordRe_("reinstat(?:e|es|ed|ing|ement)"),
    asciiWordRe_("(?:ban(?:s)?|export[\\s-]+control(?:s)?|sanction(?:s)?|tariff(?:s)?|restriction(?:s)?)(?:\\s+[a-z0-9'-]+){0,2}\\s+(?:lifted|eased|revoked|dropped|waived|removed|suspended|reversed)"),
    asciiWordRe_("(?:lift|lifts|lifted|lifting|ease|eases|eased|easing|revoke|revokes|revoked|revoking|drop|drops|dropped|waive|waives|waived|remove|removes|removed|suspend|suspends|suspended|reverse|reverses|reversed)(?:\\s+[a-z0-9'-]+){0,3}\\s+(?:ban(?:s)?|export[\\s-]+control(?:s)?|sanction(?:s)?|tariff(?:s)?|restriction(?:s)?)"),
    asciiWordRe_("(?:investigation|probe|antitrust\\s+(?:case|suit|lawsuit|probe|investigation)|lawsuit)(?:\\s+[a-z0-9'-]+){0,2}\\s+(?:dropped|dismissed|closed|settled|ended)"),
    asciiWordRe_("(?:drop|drops|dropped|dismiss|dismisses|dismissed|close|closes|closed|end|ends|ended|settle|settles|settled)(?:\\s+[a-z0-9'-]+){0,2}\\s+(?:investigation|probe|antitrust\\s+(?:case|suit|lawsuit|probe|investigation)|lawsuit)"),
    new RegExp(`復職|官復原職|重掌|回任(?:執行長|董事長|副董事長|總經理|CEO)|${ZH_ROLE}[^，。；\\n]{0,4}(?:回歸|回任|復職)`),
    /解禁|撤銷禁令|解除(?:禁令|管制|制裁|出口管制)|豁免關稅|取消關稅|暫緩關稅/,
    /(?:禁令|禁售令|出口管制|管制|制裁|關稅)(?:已經|已|將|遭|獲得|獲|正式|宣布|同意|達成|全面|終於){0,2}(?:撤銷|撤除|撤回|解除|取消|暫緩|豁免|放寬|鬆綁)/,
    /(?:撤銷|撤除|撤回|解除|取消|暫緩|豁免|放寬|鬆綁)(?:對[^，。；、,;：:！？!?\s]{1,8}?的?)?(?:部分|相關|多項|全部|所有|對等|加徵|新增|額外|懲罰性)?(?:禁令|禁售令|出口管制|管制|制裁|關稅)/,
    /(?:調查|訴訟|官司|告訴|指控|反壟斷案)(?:已經|已|將|遭|獲得|獲|正式|宣布|同意|達成|全面|終於){0,2}(?:撤回|撤銷|撤案|不起訴|和解)/,
    /(?:撤回|撤銷|終止)(?:對[^，。；、,;：:！？!?\s]{1,8}?的?)?(?:反壟斷|反傾銷|反補貼)?(?:調查|訴訟|告訴|指控)/
  ],
  SECURITY_ADVISORY: [
    asciiWordRe_("(?:nsa|cisa|fbi|ncsc|gchq|national\\s+security\\s+agency|cybersecurity\\s+and\\s+infrastructure\\s+security\\s+agency)(?:\\s+[a-z0-9'-]+){0,3}\\s+(?:warn|warns|warned|warning|warnings|urge|urges|urged|urging|advisory|advisories|alert|alerts|directive|directives)"),
    asciiWordRe_("(?:warning|warnings|advisory|advisories|alert|alerts|directive|directives)\\s+(?:from|by)\\s+(?:the\\s+)?(?:nsa|cisa|fbi|ncsc|gchq|national\\s+security\\s+agency|cybersecurity\\s+and\\s+infrastructure\\s+security\\s+agency)"),
    new RegExp("(?:國家安全局|國安局|聯邦調查局|網路安全暨基礎設施安全局|資安署|(?<![A-Za-z0-9])(?:nsa|cisa|fbi|ncsc|gchq)(?![A-Za-z0-9]))[^，。；、,;：:！？!?]{0,12}?(?:預警|警告|示警|警示|敦促|促請|呼籲|指引|警報|促(?![成銷進使]))", "i")
  ]
};

function matchesWholeWord_(text, term) {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const isAscii = /^[\x00-\x7F]+$/.test(term);
  const re = isAscii
    ? new RegExp(`(?:^|[^A-Za-z0-9])${escaped}(?:$|[^A-Za-z0-9])`, "i")
    : new RegExp(escaped, "i");
  return re.test(text);
}

function classifyTier_(sourceOnly) {
  if (!sourceOnly) return null;
  const cleaned = String(sourceOnly).trim();
  if (!cleaned) return null;
  if (CONFIG.TIER1_SOURCES.some(s => matchesWholeWord_(cleaned, s))) return "TIER_1";
  if (CONFIG.TIER2_SOURCES.some(s => matchesWholeWord_(cleaned, s))) return "TIER_2";
  return null;
}

function detectEventTags_(headline) {
  const tags = [];
  headline = neutraliseZhNounUse_(headline);
  Object.keys(EVENT_PATTERNS).forEach(tag => {
    if (EVENT_PATTERNS[tag].some(re => re.test(headline))) {
      tags.push(tag);
    }
  });
  return tags;
}

function filterAndRankItems_(rssItems, nowMs, maxItems) {
  const cutoffMs = nowMs - CONFIG.MAX_AGE_DAYS * 24 * 60 * 60 * 1000;
  const filtered = [];

  rssItems.forEach(news => {
    const pubMs = Date.parse(news.pubDate);
    if (isNaN(pubMs) || pubMs < cutoffMs || pubMs > nowMs + 24 * 60 * 60 * 1000) return;

    const tier = classifyTier_(news.source);
    if (!tier) return;

    let cleanTitle = news.title || "";
    const suffix = " - " + news.source;
    if (news.source && cleanTitle.endsWith(suffix)) {
      cleanTitle = cleanTitle.slice(0, -suffix.length).trim();
    }

    const cleanLower = cleanTitle.toLowerCase();
    if (cleanLower.includes("stock price, news, quote and history") || 
        cleanLower.includes("interactive stock chart")) {
      return;
    }
    if (/\b[A-Z]{1,6}\d{6}[CP]\d{8}\b/.test(cleanTitle)) {
      return;
    }

    const eventTags = detectEventTags_(cleanTitle);
    filtered.push({
      tier: tier,
      title: news.title,
      source: news.source,
      pubMs: pubMs,
      pubDate: new Date(pubMs).toISOString(),
      link: news.link,
      eventTags: eventTags
    });
  });

  // G4: 全部過濾完、排序後才截量（Tier-1 -> 命中事件 -> 最新）
  filtered.sort((a, b) => {
    const tA = a.tier === "TIER_1" ? 0 : 1;
    const tB = b.tier === "TIER_1" ? 0 : 1;
    if (tA !== tB) return tA - tB;
    const eA = a.eventTags.length > 0 ? 0 : 1;
    const eB = b.eventTags.length > 0 ? 0 : 1;
    if (eA !== eB) return eA - eB;
    return b.pubMs - a.pubMs;
  });

  return filtered.slice(0, maxItems);
}

function isHighImpactAlert_(rec) {
  if (!rec || rec.tier !== "TIER_1" || !Array.isArray(rec.eventTags)) return false;
  return rec.eventTags.some(t =>
    t === "TYPE_A_GOVERNANCE" || t === "TYPE_B_FUNDAMENTAL_SHOCK" || t === "REVERSAL_CATALYST"
  );
}

function runTrustedNewsWatcher() {
  const props = PropertiesService.getScriptProperties();
  const seenMap = JSON.parse(props.getProperty("SEEN_NEWS_KEYS") || "{}");
  const now = new Date();
  const nowStr = Utilities.formatDate(now, "Asia/Taipei", "yyyy-MM-dd HH:mm");
  const todayStr = Utilities.formatDate(now, "Asia/Taipei", "yyyy-MM-dd");

  const shockAlerts = [];
  const allTrusted = [];

  CONFIG.WATCHLIST.forEach(item => {
    const rssItems = fetchGoogleNewsRss_(item.query, item.lang);
    const ranked = filterAndRankItems_(rssItems, now.getTime(), CONFIG.MAX_ITEMS_PER_QUERY);
    ranked.forEach(rec => {
      const dedupeKey = Utilities.base64EncodeWebSafe(rec.title.slice(0, 80));
      const isNew = !seenMap[dedupeKey];
      const hasHighImpact = isHighImpactAlert_(rec);

      const enriched = Object.assign({}, rec, {
        label: item.label,
        spilloverTW: item.spilloverTW,
        isNew: isNew
      });
      allTrusted.push(enriched);
      if (isNew && hasHighImpact) {
        shockAlerts.push(enriched);
        seenMap[dedupeKey] = todayStr;
      }
    });
  });

  const keys = Object.keys(seenMap);
  if (keys.length > 200) {
    keys.slice(0, keys.length - 200).forEach(k => delete seenMap[k]);
  }
  props.setProperty("SEEN_NEWS_KEYS", JSON.stringify(seenMap));

  if (allTrusted.length > 0) {
    writeBriefToDrive_(todayStr, nowStr, allTrusted, shockAlerts);
  }
  if (shockAlerts.length > 0) {
    sendShockEmail_(nowStr, shockAlerts);
  }
}

function fetchGoogleNewsRss_(query, lang) {
  const q = encodeURIComponent(`${query} when:${CONFIG.MAX_AGE_DAYS}d`);
  const url = lang === "zh-TW"
    ? `https://news.google.com/rss/search?q=${q}&hl=zh-TW&gl=TW&ceid=TW:zh-Hant`
    : `https://news.google.com/rss/search?q=${q}&hl=en-US&gl=US&ceid=US:en`;

  const resp = UrlFetchApp.fetch(url, { muteHttpExceptions: true });
  if (resp.getResponseCode() !== 200) return [];

  const doc = XmlService.parse(resp.getContentText());
  const channel = doc.getRootElement().getChild("channel");
  if (!channel) return [];

  // 讀取全部 item，交由 filterAndRankItems_ 排序後再截量（G4）
  return channel.getChildren("item").map(el => {
    const title = (el.getChildText("title") || "").trim();
    const link = (el.getChildText("link") || "").trim();
    const pubDate = (el.getChildText("pubDate") || "").trim();
    const sourceEl = el.getChild("source");
    const source = sourceEl ? (sourceEl.getText() || "").trim() : "";
    return { title, link, pubDate, source };
  });
}

function getOrCreateFolder_(parent, name) {
  const iter = parent.getFoldersByName(name);
  return iter.hasNext() ? iter.next() : parent.createFolder(name);
}

function writeBriefToDrive_(todayStr, nowStr, allTrusted, shockAlerts) {
  const rootFolder = getOrCreateFolder_(DriveApp, CONFIG.ROOT_FOLDER_NAME);
  const inboxFolder = getOrCreateFolder_(rootFolder, CONFIG.INBOX_SUBFOLDER_NAME);
  const fileName = `${todayStr}_Trusted_News_Feed.md`;

  const lines = [
    `# 近 ${CONFIG.MAX_AGE_DAYS} 日可信新聞事件雷達（更新時間：${nowStr} 台北時間）`,
    "",
    `- **高衝擊／反轉事件數**：${shockAlerts.length} 筆`,
    `- **近 3 日可信來源新聞總數**：${allTrusted.length} 筆（僅比對來源欄 Tier-1 / Tier-2，排序後截量）`,
    "",
    "## 高衝擊與反轉事件摘要（供 Gemini Pro #1 進行事件定性）"
  ];

  if (shockAlerts.length === 0) {
    lines.push("- 近 3 天內無新增高衝擊事件新聞。");
  } else {
    shockAlerts.forEach((a, i) => {
      lines.push(`${i + 1}. **[${a.tier}] [${a.label}]** ${a.title}`);
      lines.push(`   - 事件標籤：\`${a.eventTags.join(", ")}\` ｜ 台股連動清單：\`${a.spilloverTW}\``);
      lines.push(`   - 來源：\`${a.source}\` ｜ 發布時間（UTC）：\`${a.pubDate}\` ｜ 連結：${a.link}`);
    });
  }

  lines.push("", "## 近 3 日可信新聞全清單");
  allTrusted.slice(0, 20).forEach((n, i) => {
    lines.push(`${i + 1}. **[${n.tier}]** (${n.label}) ${n.title} — \`${n.source}\` (${n.pubDate})`);
  });

  const content = lines.join("\n");
  const existing = inboxFolder.getFilesByName(fileName);
  if (existing.hasNext()) {
    existing.next().setContent(content);
  } else {
    inboxFolder.createFile(fileName, content, MimeType.PLAIN_TEXT);
  }
}

function sendShockEmail_(nowStr, shockAlerts) {
  const recipient = CONFIG.ALERT_EMAIL || Session.getActiveUser().getEmail();
  if (!recipient) return;

  const subject = `[Red-Team 事件雷達] 近 3 日偵測到 ${shockAlerts.length} 則可信重大事件新聞（${nowStr}）`;
  const bodyLines = [
    `Investment Red-Team 可信新聞雷達偵測到重大事件（${nowStr}，限 3 天內且僅比對來源欄）：`,
    "（僅供客觀事件追蹤與風險覆核，不含買賣操作指令）",
    ""
  ];
  shockAlerts.forEach((a, idx) => {
    bodyLines.push(`${idx + 1}. [${a.tier}] ${a.label}：${a.title}`);
    bodyLines.push(`   事件標籤：${a.eventTags.join(", ")} ｜ 台股供應鏈關聯：${a.spilloverTW}`);
    bodyLines.push(`   來源：${a.source} ｜ 發布時間：${a.pubDate}`);
    bodyLines.push(`   連結：${a.link}`, "");
  });
  bodyLines.push("完整檔案已同步至 Google 雲端硬碟：Investment-Red-Team-Hub / 00_Inbox_Context");

  GmailApp.sendEmail(recipient, subject, bodyLines.join("\n"));
}

/**
 * 離線自測函式（可在 Google Apps Script 編輯器直接執行，或以 Node.js 執行）
 */
function testRulesLocally() {
  const log = typeof Logger !== "undefined" && Logger.log ? (m) => Logger.log(m) : (m) => console.log(m);
  const nowMs = Date.parse("2026-11-29T12:00:00Z");
  const freshDate = "Fri, 27 Nov 2026 08:00:00 GMT";
  const staleDate = "Mon, 20 Jul 2026 08:00:00 GMT";

  const cases = [
    ["R1 bank/software 不誤判", detectEventTags_("Bank software").length === 0],
    ["R2 標題含媒體名不升級", classifyTier_("CMoney") === null],
    ["G1 returns to shareholders 不判反轉", !detectEventTags_("Nvidia returns $10 billion to shareholders").includes("REVERSAL_CATALYST")],
    ["G1 營收回歸成長軌道 不判反轉", !detectEventTags_("台積電營收回歸成長軌道").includes("REVERSAL_CATALYST")],
    ["G1 returns as CEO 判反轉", detectEventTags_("Founder returns as CEO after board vote").includes("REVERSAL_CATALYST")],
    ["G1 解禁 判反轉", detectEventTags_("美方宣布對部分晶片解禁").includes("REVERSAL_CATALYST")],
    ["G2 CEO says 中性不判衝擊", detectEventTags_("Nvidia CEO says AI demand remains strong").length === 0],
    ["G2 董事長出席頒獎典禮 不判衝擊", detectEventTags_("台積電董事長出席頒獎典禮").length === 0],
    ["G2 董事長遭撤換 判治理衝擊", detectEventTags_("公司董事長遭撤換引發震盪").includes("TYPE_A_GOVERNANCE")],
    ["G3 export-control 命中", detectEventTags_("US weighs export-control rules").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3 investigating 命中", detectEventTags_("SEC investigating chipmaker").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3 recalls 命中", detectEventTags_("Company recalls 2 million units").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3 檢調搜索約談 命中", detectEventTags_("公司遭檢調搜索約談").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G2b CFO quit 判治理衝擊", detectEventTags_("Micron CFO quit after audit dispute").includes("TYPE_A_GOVERNANCE")],
    ["G2b chairman to retire 判治理衝擊", detectEventTags_("TSMC chairman to retire next year").includes("TYPE_A_GOVERNANCE")],
    ["G2b 董事長宣布退休 判治理衝擊", detectEventTags_("聯發科董事長宣布退休").includes("TYPE_A_GOVERNANCE")],
    ["G2b 總經理交棒 判治理衝擊", detectEventTags_("鴻海總經理交棒").includes("TYPE_A_GOVERNANCE")],
    ["G2b 財務長離職 判治理衝擊", detectEventTags_("公司財務長離職").includes("TYPE_A_GOVERNANCE")],
    ["G2b 獨立董事辭任 判治理衝擊", detectEventTags_("獨立董事辭任引發關注").includes("TYPE_A_GOVERNANCE")],
    ["G2b 勞工退休金 不判治理衝擊", !detectEventTags_("勞工退休金制度調整").includes("TYPE_A_GOVERNANCE")],
    ["G3b 調查顯示 不判利空", !detectEventTags_("調查顯示半導體景氣回溫").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 市場調查 不判利空", !detectEventTags_("最新市場調查看好AI需求").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 問卷調查 不判利空", !detectEventTags_("年度問卷調查結果公布").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 搜索引擎 不判利空", !detectEventTags_("搜索引擎市占率變化").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 主管機關展開調查 判利空", detectEventTags_("主管機關展開調查").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 調查局搜索公司 判利空", detectEventTags_("調查局搜索公司").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3b 公司遭調查 判利空", detectEventTags_("公司遭調查引發波動").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G2c 職稱夾逗號與年齡 判治理衝擊", detectEventTags_("Intel CFO, 61, retires").includes("TYPE_A_GOVERNANCE")],
    ["G2c 職稱夾括號年齡 判治理衝擊", detectEventTags_("Apple COO (59) to retire").includes("TYPE_A_GOVERNANCE")],
    ["G2c 中文同分句 12 字內 判治理衝擊", detectEventTags_("董事長預計於明年股東會後正式退休").includes("TYPE_A_GOVERNANCE")],
    ["G2c 中文跨逗號 不判治理衝擊", !detectEventTags_("董事長出席活動，員工退休金制度調整").includes("TYPE_A_GOVERNANCE")],
    ["G2c 職稱單獨出現 不判治理衝擊", !detectEventTags_("CFO, 52, discusses margin outlook").includes("TYPE_A_GOVERNANCE")],
    ["G3c 信心調查 不判利空", !detectEventTags_("美國消費者信心調查下滑").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 受調查企業 不判利空", !detectEventTags_("受調查企業多數計畫加薪").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 接受調查的投資人 不判利空", !detectEventTags_("接受市場調查的投資人多數樂觀").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 配合調查的廠商 不判利空", !detectEventTags_("配合調查的廠商中多數樂觀").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 搜索業者 不判利空", !detectEventTags_("搜索業者百度營收成長").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 遭地檢署調查 判利空", detectEventTags_("公司遭地檢署調查").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 辦公室被搜索 判利空", detectEventTags_("總經理辦公室被搜索").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 機關為主詞 判利空", detectEventTags_("警方昨天搜索工廠").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 立案調查 判利空", detectEventTags_("商務部立案調查進口晶片").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3c 搜索票 判利空", detectEventTags_("法院核發搜索票").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 商務部調查顯示 不判利空", !detectEventTags_("商務部調查顯示零售銷售回溫").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 主管機關調查顯示 不判利空", !detectEventTags_("主管機關調查顯示保險滲透率上升").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 被調查機構評為 不判利空", !detectEventTags_("該公司被調查機構評為最佳雇主").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 研究機構展開調查 不判利空", !detectEventTags_("研究機構展開調查，訪問五百家企業").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 被搜索次數 不判利空", !detectEventTags_("被搜索次數最多的關鍵字是AI").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 遭機關全名調查 判利空", detectEventTags_("公司遭美國聯邦貿易委員會調查").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 政府展開調查 判利空", detectEventTags_("美國政府對該公司展開調查").includes("TYPE_B_FUNDAMENTAL_SHOCK")],
    ["G3d 檢方調查發現 判利空", detectEventTags_("檢方調查發現資金流向不明").includes("TYPE_B_FUNDAMENTAL_SHOCK")]
  ];

  const ranked = filterAndRankItems_(
    [
      { title: "market note 1", source: "CNBC", pubDate: freshDate, link: "x" },
      { title: "market note 2", source: "CNBC", pubDate: freshDate, link: "x" },
      { title: "market note 3", source: "CNBC", pubDate: freshDate, link: "x" },
      { title: "market note 4", source: "CNBC", pubDate: freshDate, link: "x" },
      { title: "CEO resigns", source: "Reuters", pubDate: freshDate, link: "x" },
      { title: "CEO resigns old", source: "Reuters", pubDate: staleDate, link: "x" }
    ],
    nowMs,
    4
  );
  cases.push(["G4 先排序後截量且剔除逾3天", ranked.length === 4 && ranked[0].tier === "TIER_1" && ranked.every(x => x.title !== "CEO resigns old")]);
  cases.push(["G1-003 Tier-1 公開資訊觀測站", classifyTier_("公開資訊觀測站") === "TIER_1"]);
  cases.push(["G1-003 Tier-2 Investing.com", classifyTier_("Investing.com") === "TIER_2"]);
  cases.push(["G1-003 Tier-2 財訊", classifyTier_("財訊") === "TIER_2"]);
  cases.push(["G1-003 Tier-2 商業周刊", classifyTier_("商業周刊") === "TIER_2"]);
  cases.push(["G1-003 Tier-2 數位時代", classifyTier_("數位時代") === "TIER_2"]);
  cases.push(["G1-003 警示 Tier-1+TYPE_A 為 true", isHighImpactAlert_({ tier: "TIER_1", eventTags: ["TYPE_A_GOVERNANCE"] }) === true]);
  cases.push(["G1-003 警示 Tier-1+TYPE_B 為 true", isHighImpactAlert_({ tier: "TIER_1", eventTags: ["TYPE_B_FUNDAMENTAL_SHOCK"] }) === true]);
  cases.push(["G1-003 警示 Tier-2+TYPE_A 為 false", isHighImpactAlert_({ tier: "TIER_2", eventTags: ["TYPE_A_GOVERNANCE"] }) === false]);
  cases.push(["G1-003 警示 Tier-1+僅TYPE_C 為 false", isHighImpactAlert_({ tier: "TIER_1", eventTags: ["TYPE_C_MACRO_TARIFF"] }) === false]);
  cases.push(["G1-003 警示 Tier-1+REVERSAL_CATALYST 為 true", isHighImpactAlert_({ tier: "TIER_1", eventTags: ["REVERSAL_CATALYST"] }) === true]);
  const g11 = (title) => filterAndRankItems_(
    [{ title: title, source: "Yahoo Finance", pubDate: freshDate, link: "x" }],
    nowMs,
    6
  ).length;
  cases.push(["G1-004 排除 OCC 選擇權含報價字樣頁", g11("AAPL Dec 2026 307.500 call (AAPL261202C00307500) stock price, news, quote and history - Yahoo Finance") === 0]);
  cases.push(["G1-004 排除 OCC 選擇權合約代碼頁", g11("Some fake option XYZ123456P12345678 - Yahoo Finance") === 0]);
  cases.push(["G1-004 排除報價頁 stock price, news, quote and history", g11("Stock price, news, quote and history for AAPL - Yahoo Finance") === 0]);
  cases.push(["G1-004 排除互動線圖頁 interactive stock chart", g11("Interactive stock chart for AAPL - Yahoo Finance") === 0]);
  cases.push(["G1-004 保留一般新聞", g11("Genuine Apple news without quote words - Yahoo Finance") === 1]);
  cases.push(["G1-004 保留含 call/put 字樣之財報新聞", g11("Earnings call: AAPL options look good as call and put volume increases - Yahoo Finance") === 1]);
  cases.push(["G1-004 保留含 stock price/interactive 字樣之新聞", g11("AAPL stock price surges after interactive event - Yahoo Finance") === 1]);
  cases.push(["TASK-008 判反轉: 美方宣布禁令撤銷，華為恢復採購", detectEventTags_("美方宣布禁令撤銷，華為恢復採購").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 對俄制裁已全面解除", detectEventTags_("對俄制裁已全面解除").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 部分晶片出口管制將放寬", detectEventTags_("部分晶片出口管制將放寬").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 美國取消對中國的關稅", detectEventTags_("美國取消對中國的關稅").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 白宮暫緩加徵關稅", detectEventTags_("白宮暫緩加徵關稅").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 蘋果與司法部的訴訟達成和解", detectEventTags_("蘋果與司法部的訴訟達成和解").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 檢方對該公司董事長的指控遭撤銷", detectEventTags_("檢方對該公司董事長的指控遭撤銷").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: 商務部終止對台反傾銷調查", detectEventTags_("商務部終止對台反傾銷調查").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 判反轉: FTC撤回對微軟的訴訟", detectEventTags_("FTC撤回對微軟的訴訟").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 不判反轉: 禁令仍未解除", !detectEventTags_("禁令仍未解除").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 不判反轉: 關稅暫不取消", !detectEventTags_("關稅暫不取消").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 不判反轉: 禁令導致訂單取消", !detectEventTags_("禁令導致訂單取消").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 不判反轉: 歐盟對高通反壟斷調查結案，處以罰款", !detectEventTags_("歐盟對高通反壟斷調查結案，處以罰款").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-008 不判反轉: 公司調查後終止合約", !detectEventTags_("公司調查後終止合約").includes("REVERSAL_CATALYST")]);
  cases.push(["TASK-010 判安全預警: AI 公司通報密碼學新發現...", detectEventTags_("AI 公司通報密碼學新發現，NSA 促國安系統加速轉向後量子密碼，列出 6 項優先行動").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: 美國國家安全局發布後量子密碼預警", detectEventTags_("美國國家安全局發布後量子密碼預警").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: CISA 敦促聯邦機構修補漏洞", detectEventTags_("CISA 敦促聯邦機構修補漏洞").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: 聯邦調查局警告勒索軟體攻擊升溫", detectEventTags_("聯邦調查局警告勒索軟體攻擊升溫").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: NSA urges agencies to adopt post-quantum cryptography", detectEventTags_("NSA urges agencies to adopt post-quantum cryptography").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: CISA issues emergency directive on Ivanti flaw", detectEventTags_("CISA issues emergency directive on Ivanti flaw").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: FBI and CISA warn of ransomware targeting hospitals", detectEventTags_("FBI and CISA warn of ransomware targeting hospitals").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 判安全預警: Joint advisory from the NSA on quantum risk", detectEventTags_("Joint advisory from the NSA on quantum risk").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: 美科技巨頭聯手示警量子安全風險 加密貨幣價格重挫", !detectEventTags_("美科技巨頭聯手示警量子安全風險 加密貨幣價格重挫").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: 國安局長遭撤換", !detectEventTags_("國安局長遭撤換").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: 國安局促成美台合作", !detectEventTags_("國安局促成美台合作").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: 專家警告：NSA 監控爭議再起", !detectEventTags_("專家警告：NSA 監控爭議再起").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: NSA 預算遭刪減", !detectEventTags_("NSA 預算遭刪減").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: Morgan Stanley warns of AI bubble", !detectEventTags_("Morgan Stanley warns of AI bubble").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: FBI arrests hacker in Taiwan", !detectEventTags_("FBI arrests hacker in Taiwan").includes("SECURITY_ADVISORY")]);
  cases.push(["TASK-010 不判安全預警: 隔夜美股三大指數走勢分化...", !detectEventTags_("隔夜美股三大指數走勢分化，道指回落、標普與納指上漲").includes("SECURITY_ADVISORY")]);

  let passed = 0;
  cases.forEach(([name, ok]) => {
    if (ok) passed += 1;
    log(`${ok ? "PASS" : "FAIL"} ${name}`);
  });
  log(`== GAS Self-Test: ${passed}/${cases.length} PASS`);
  if (passed !== cases.length) {
    throw new Error(`GAS self-test failed: ${passed}/${cases.length}`);
  }
}
