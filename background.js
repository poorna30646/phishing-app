// background.js
// Service worker handles URL checks and APK download interception.

const DEFAULT_SETTINGS = {
  vtApiKey: "",           // VirusTotal API v3 key (put in popup)
  gsbApiKey: "",          // Google Safe Browsing API key (optional)
  blockOnMalicious: true  // automatically block downloads flagged malicious
};

// load settings
async function getSettings() {
  return new Promise(resolve => {
    chrome.storage.sync.get(DEFAULT_SETTINGS, items => resolve(items));
  });
}

// Helper: show desktop notification
function notify(title, message) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon128.png",
    title,
    message
  });
}

// Check a URL using Google Safe Browsing (if API key provided) -> returns {verdict: "safe"|"malicious"|"unknown", raw: ...}
// NOTE: You must enable Google Safe Browsing API in GCP and provide key.
async function checkUrlWithGSB(url, gsbKey) {
  if (!gsbKey) return { verdict: "unknown", raw: null };
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${gsbKey}`;
    const body = {
      client: { clientId: "site-apk-guard", clientVersion: "1.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }]
      }
    };
    const r = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    const json = await r.json();
    const verdict = json && Object.keys(json).length ? "malicious" : "safe";
    return { verdict, raw: json };
  } catch (e) {
    return { verdict: "unknown", raw: e.toString() };
  }
}

// Check a URL or hash with VirusTotal v3 (you must supply key). For a URL we use /urls endpoint; for file hash use /files/{hash}
async function checkWithVirusTotal({ type, value, apiKey }) {
  if (!apiKey) return { verdict: "unknown", raw: null };
  try {
    if (type === "url") {
      // Submit/lookup URL
      // Encode
      const id = btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const r = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, {
        headers: { "x-apikey": apiKey }
      });
      const json = await r.json();
      // Interpret: if any vendor flags malicious in last_analysis_stats
      const stats = json.data?.attributes?.last_analysis_stats;
      if (stats) {
        if ((stats.malicious || 0) > 0) return { verdict: "malicious", raw: json };
        if ((stats.suspicious || 0) > 0) return { verdict: "suspicious", raw: json };
        return { verdict: "safe", raw: json };
      }
      return { verdict: "unknown", raw: json };
    } else if (type === "hash") {
      const r = await fetch(`https://www.virustotal.com/api/v3/files/${value}`, {
        headers: { "x-apikey": apiKey }
      });
      const json = await r.json();
      const stats = json.data?.attributes?.last_analysis_stats;
      if (stats) {
        if ((stats.malicious || 0) > 0) return { verdict: "malicious", raw: json };
        if ((stats.suspicious || 0) > 0) return { verdict: "suspicious", raw: json };
        return { verdict: "safe", raw: json };
      }
      return { verdict: "unknown", raw: json };
    }
    return { verdict: "unknown", raw: null };
  } catch (e) {
    return { verdict: "unknown", raw: e.toString() };
  }
}

// Compute SHA-256 of an ArrayBuffer
async function sha256Hex(arrayBuffer) {
  const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

// Intercept download creation
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  try {
    if (!downloadItem || !downloadItem.filename) return;
    const lower = downloadItem.filename.toLowerCase();
    if (!lower.endsWith(".apk")) return; // only handle APKs

    const settings = await getSettings();
    const vtKey = settings.vtApiKey;
    const gsbKey = settings.gsbApiKey;
    const blockOnMalicious = settings.blockOnMalicious;

    // Cancel original download to scan first
    chrome.downloads.cancel(downloadItem.id, () => {
      // proceed to fetch the file ourselves and scan
      scanApkBeforeAllow(downloadItem, vtKey, blockOnMalicious);
    });
  } catch (e) {
    console.error("Error in onCreated:", e);
  }
});

// Fetch the APK, compute hash, query VT, then re-download or cancel
async function scanApkBeforeAllow(downloadItem, vtKey, blockOnMalicious) {
  try {
    const url = downloadItem.finalUrl || downloadItem.url || downloadItem.id;

    // Try to fetch the file bytes ourselves
    let resp;
    try {
      resp = await fetch(url);
      if (!resp.ok) throw new Error("Fetch failed: " + resp.status);
    } catch (e) {
      notify("APK Scan failed", "Could not fetch APK for scanning. Download will proceed unchecked.");
      // If we couldn't fetch, attempt to re-trigger the download (best-effort)
      chrome.downloads.download({ url }, () => {});
      return;
    }

    const ab = await resp.arrayBuffer();
    const hash = await sha256Hex(ab);

    const vtResult = await checkWithVirusTotal({ type: "hash", value: hash, apiKey: vtKey });

    // Notify and act based on result
    if (vtResult.verdict === "malicious") {
      notify("APK flagged malicious", `APK ${downloadItem.filename} was flagged by VirusTotal. Download blocked.`);
      // do not re-download
      return;
    } else if (vtResult.verdict === "suspicious" && blockOnMalicious) {
      notify("APK suspicious", `APK ${downloadItem.filename} appears suspicious. Download blocked.`);
      return;
    } else {
      // Safe or unknown - re-create download from blob
      const blob = new Blob([ab]);
      const blobUrl = URL.createObjectURL(blob);
      chrome.downloads.download({ url: blobUrl, filename: downloadItem.filename }, () => {
        // revoke object URL later
        setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
      });
      notify("APK allowed", `APK ${downloadItem.filename} scanned and allowed.`);
      return;
    }
  } catch (e) {
    console.error("scanApkBeforeAllow error:", e);
    notify("APK scan error", "Error while scanning APK. Download may proceed.");
    // re-trigger original download as fallback
    chrome.downloads.download({ url: downloadItem.finalUrl || downloadItem.url }, () => {});
  }
}

// Message API for content/popup scripts
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const settings = await getSettings();
    if (msg.type === "checkUrl") {
      const url = msg.url;
      // First check GSB
      const gsb = await checkUrlWithGSB(url, settings.gsbApiKey);
      if (gsb.verdict === "malicious") {
        sendResponse({ verdict: "malicious", source: "gsb", raw: gsb.raw });
        return;
      }
      // Then check VirusTotal
      const vt = await checkWithVirusTotal({ type: "url", value: url, apiKey: settings.vtApiKey });
      sendResponse({ verdict: vt.verdict || "unknown", source: "virustotal", raw: vt.raw });
    } else if (msg.type === "getSettings") {
      sendResponse(settings);
    } else if (msg.type === "saveSettings") {
      chrome.storage.sync.set(msg.settings, () => sendResponse({ ok: true }));
    }
  })();
  // keep channel open
  return true;
});
