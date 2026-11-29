/**
 * Investment Red-Team v2 — Google Apps Script 可信新聞突發事件監控小程式（完全免費）
 *
 * 嚴格規則：
 * 1. 新聞限 3 天內（MAX_AGE_DAYS = 3），逾時或無日期直接忽略。
 * 2. 只比對 RSS `<source>` 來源欄（絕不拿新聞標題比對媒體白名單）。
 * 3. 英文關鍵字採用整詞比對（避免 ban 誤判 bank、war 誤判 software）。
 * 4. 僅提供客觀事件與風險摘要，不輸出買賣行動指令。
 */

const CONFIG = {
  ROOT_FOLDER_NAME: "Investment-Red-Team-Hub",
  INBOX_SUBFOLDER_NAME: "00_Inbox_Context",
  ALERT_EMAIL: "",
  MAX_AGE_DAYS: 3,

  WATCHLIST: [
    { query: "NVDA stock", lang: "en", label: "NVDA（AI 龍頭）", spilloverTW: "2330, 2382, 3231, 2317" },
    { query: "TSMC OR 2330 台股", lang: "zh-TW", label: "台積電 (2330)", spilloverTW: "2330, 3711" },
    { query: "Apple AAPL stock", lang: "en", label: "AAPL", spilloverTW: "2330, 2317, 3008" },
    { query: "台股 半導體 關稅 OR 禁令", lang: "zh-TW", label: "台股系統風險", spilloverTW: "0050, 2330" }
  ],

  // 僅比對 RSS <source> 欄位
  TIER1_SOURCES: [
    "reuters", "bloomberg", "wall street journal", "wsj", "financial times",
    "associated press", "ap news", "sec.gov", "pr newswire", "business wire", "中央社", "cna"
  ],
  TIER2_SOURCES: [
    "cnbc", "yahoo finance", "marketwatch", "barron's", "barrons", "nikkei",
    "經濟日報", "工商時報", "鉅亨網", "moneydj", "科技新報"
  ],

  // 英文將以整詞邊界比對；中文以精確詞組比對
  SHOCK_KEYWORDS: [
    "resign", "resigns", "resigned", "resignation", "steps down", "stepped down",
    "ousted", "reinstated", "returns as ceo", "ceo", "chief executive",
    "ban", "bans", "banned", "export control", "export controls", "tariff", "tariffs",
    "sanction", "sanctions", "antitrust", "guidance cut", "order cut", "investigation",
    "辭職", "請辭", "復職", "回歸", "執行長", "董事長", "換帥",
    "禁令", "出口管制", "關稅", "砍單", "下修財測", "反壟斷", "調查", "重訊"
  ]
};

function runTrustedNewsWatcher() {
  const props = PropertiesService.getScriptProperties();
  const seenMap = JSON.parse(props.getProperty("SEEN_NEWS_KEYS") || "{}");
  const now = new Date();
  const cutoffMs = now.getTime() - CONFIG.MAX_AGE_DAYS * 24 * 60 * 60 * 1000;
  const nowStr = Utilities.formatDate(now, "Asia/Taipei", "yyyy-MM-dd HH:mm");
  const todayStr = Utilities.formatDate(now, "Asia/Taipei", "yyyy-MM-dd");

  const shockAlerts = [];
  const allTrusted = [];

  CONFIG.WATCHLIST.forEach(item => {
    const rssItems = fetchGoogleNewsRss_(item.query, item.lang);
    rssItems.forEach(news => {
      // 1. 限 3 天內
      const pubMs = Date.parse(news.pubDate);
      if (isNaN(pubMs) || pubMs < cutoffMs || pubMs > now.getTime() + 24 * 60 * 60 * 1000) {
        return;
      }

      // 2. 僅比對 <source> 來源欄
      const tier = classifyTier_(news.source);
      if (!tier) return;

      // 3. 移除尾端 " - <Source>" 後再做整詞關鍵字比對
      let cleanTitle = news.title;
      const suffix = " - " + news.source;
      if (news.source && cleanTitle.endsWith(suffix)) {
        cleanTitle = cleanTitle.slice(0, -suffix.length).trim();
      }
      const matchedKeywords = findShockKeywords_(cleanTitle);

      const dedupeKey = Utilities.base64EncodeWebSafe(news.title.slice(0, 80));
      const isNew = !seenMap[dedupeKey];

      const record = {
        label: item.label,
        spilloverTW: item.spilloverTW,
        tier: tier,
        title: news.title,
        source: news.source,
        pubDate: new Date(pubMs).toISOString(),
        link: news.link,
        keywords: matchedKeywords,
        isNew: isNew
      };

      allTrusted.push(record);
      if (isNew && matchedKeywords.length > 0) {
        shockAlerts.push(record);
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

  const entries = channel.getChildren("item").slice(0, 15);
  return entries.map(el => {
    const title = (el.getChildText("title") || "").trim();
    const link = (el.getChildText("link") || "").trim();
    const pubDate = (el.getChildText("pubDate") || "").trim();
    const sourceEl = el.getChild("source");
    const source = sourceEl ? (sourceEl.getText() || "").trim() : "";
    return { title, link, pubDate, source };
  });
}

function matchesWholeWord_(text, term) {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const isAscii = /^[\x00-\x7F]+$/.test(term);
  const re = isAscii
    ? new RegExp(`(^|[^A-Za-z0-9])${escaped}($|[^A-Za-z0-9])`, "i")
    : new RegExp(escaped, "i");
  return re.test(text);
}

function classifyTier_(sourceOnly) {
  if (!sourceOnly) return null;
  if (CONFIG.TIER1_SOURCES.some(s => matchesWholeWord_(sourceOnly, s))) return "TIER_1";
  if (CONFIG.TIER2_SOURCES.some(s => matchesWholeWord_(sourceOnly, s))) return "TIER_2";
  return null;
}

function findShockKeywords_(headline) {
  return CONFIG.SHOCK_KEYWORDS.filter(kw => matchesWholeWord_(headline, kw));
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
    `- **高衝擊事件數**：${shockAlerts.length} 筆`,
    `- **近 3 日可信來源新聞總數**：${allTrusted.length} 筆（僅比對來源欄 Tier-1 / Tier-2，關鍵字整詞比對）`,
    "",
    "## 高衝擊事件摘要（供 Gemini Pro #1 進行事件定性）"
  ];

  if (shockAlerts.length === 0) {
    lines.push("- 近 3 天內無新增高衝擊關鍵字新聞。");
  } else {
    shockAlerts.forEach((a, i) => {
      lines.push(`${i + 1}. **[${a.tier}] [${a.label}]** ${a.title}`);
      lines.push(`   - 命中關鍵字：\`${a.keywords.join(", ")}\` ｜ 台股連動清單：\`${a.spilloverTW}\``);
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

  const subject = `[Red-Team 事件雷達] 近 3 日偵測到 ${shockAlerts.length} 則可信高衝擊新聞（${nowStr}）`;
  const bodyLines = [
    `Investment Red-Team 可信新聞雷達偵測到高衝擊事件（${nowStr}，限 3 天內且僅比對來源欄）：`,
    "（僅供客觀事件追蹤與風險覆核，不含買賣操作指令）",
    ""
  ];
  shockAlerts.forEach((a, idx) => {
    bodyLines.push(`${idx + 1}. [${a.tier}] ${a.label}：${a.title}`);
    bodyLines.push(`   關鍵字：${a.keywords.join(", ")} ｜ 台股供應鏈關聯：${a.spilloverTW}`);
    bodyLines.push(`   來源：${a.source} ｜ 發布時間：${a.pubDate}`);
    bodyLines.push(`   連結：${a.link}`, "");
  });
  bodyLines.push("完整檔案已同步至 Google 雲端硬碟：Investment-Red-Team-Hub / 00_Inbox_Context");

  GmailApp.sendEmail(recipient, subject, bodyLines.join("\n"));
}
