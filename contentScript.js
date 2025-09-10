// contentScript.js
// Runs in page context. Sends page URL to background for a safety check and shows a banner if dangerous.

(async function() {
  const url = location.href;
  // Ask background to check
  chrome.runtime.sendMessage({ type: "checkUrl", url }, (resp) => {
    if (!resp) return;
    if (resp.verdict === "malicious") {
      showWarning(resp);
    } else if (resp.verdict === "suspicious") {
      showSuspicious(resp);
    }
    // safe or unknown -> do nothing
  });

  function showWarning(resp) {
    const el = document.createElement("div");
    el.id = "safeguard-warning-banner";
    el.innerHTML = `
      <div style="font-family: Arial, sans-serif; position: fixed; top: 0; left: 0; right:0; z-index: 2147483647;
                  background: linear-gradient(90deg, #ff4d4f, #ff7861); color: white; padding: 12px 16px;
                  box-shadow: 0 2px 8px rgba(0,0,0,0.2); display:flex; align-items:center; gap:12px;">
        <strong style="margin-right:12px;">⚠️ Potentially Malicious Site</strong>
        <span style="flex:1;">This site was flagged as malicious by ${resp.source}. It's recommended you leave the site.</span>
        <button id="safeguard-leave-btn" style="background:white; color:#ff4d4f; border:none; padding:6px 10px; border-radius:6px; cursor:pointer;">Leave</button>
        <button id="safeguard-ignore-btn" style="background:transparent; color:white; border:1px solid rgba(255,255,255,0.5); padding:6px 10px; border-radius:6px; cursor:pointer; margin-left:8px;">Ignore</button>
      </div>
    `;
    document.documentElement.appendChild(el);
    document.getElementById("safeguard-leave-btn").onclick = () => window.location.href = "about:blank";
    document.getElementById("safeguard-ignore-btn").onclick = () => el.remove();
  }

  function showSuspicious(resp) {
    // smaller subtle banner
    const el = document.createElement("div");
    el.id = "safeguard-suspicious-banner";
    el.innerHTML = `
      <div style="position: fixed; bottom: 10px; right: 10px; z-index:2147483647;
                  background:#fff3bf; color:#664d03; padding:10px 14px; border-radius:8px; box-shadow:0 2px 8px rgba(0,0,0,0.15); font-family: Arial, sans-serif;">
        ⚠️ This site looks suspicious. Consider leaving.
        <button id="safeguard-sus-dismiss" style="margin-left:8px;">Dismiss</button>
      </div>
    `;
    document.documentElement.appendChild(el);
    document.getElementById("safeguard-sus-dismiss").onclick = () => el.remove();
  }
})();
