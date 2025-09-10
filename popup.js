const API_KEY = "e16e966bfae8a2d5ea712770268c44d10692a2a80e81abee8683202d9b7826eb"; 
const BASE_URL = "https://www.virustotal.com/api/v3";

// ✅ Check current page URL
document.getElementById("checkPage").addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
    const url = tabs[0].url;
    analyzeUrl(url, "status");
  });
});

// ✅ Analyze APK link
document.getElementById("analyzeApk").addEventListener("click", () => {
  const apkUrl = document.getElementById("apkLink").value.trim();
  if (apkUrl) {
    analyzeUrl(apkUrl, "apkResult");
  } else {
    document.getElementById("apkResult").innerText = "⚠️ Please enter an APK link.";
  }
});

// 🔍 Function to analyze any URL using VirusTotal
async function analyzeUrl(url, outputId) {
  const output = document.getElementById(outputId);
  output.innerText = "⏳ Analyzing...";

  try {
    // Step 1: Submit URL
    const encodedUrl = btoa(url); // base64 encode
    const res = await fetch(`${BASE_URL}/urls`, {
      method: "POST",
      headers: {
        "x-apikey": API_KEY,
        "content-type": "application/x-www-form-urlencoded"
      },
      body: `url=${url}`
    });

    const data = await res.json();
    const analysisId = data.data.id;

    // Step 2: Get analysis results
    const resultRes = await fetch(`${BASE_URL}/analyses/${analysisId}`, {
      headers: { "x-apikey": API_KEY }
    });

    const resultData = await resultRes.json();
    const stats = resultData.data.attributes.stats;

    if (stats.malicious > 0 || stats.suspicious > 0) {
      output.innerText = `🚨 Fraudulent or Malicious site/app detected!\n(${stats.malicious} engines flagged)`;
      output.className = "fraud";
    } else {
      output.innerText = `✅ Safe! (No engines flagged)\nPage/App: ${getCategory(url)}`;
      output.className = getCategory(url) === "General" ? "general" : "safe";
    }

  } catch (err) {
    output.innerText = "❌ Error analyzing URL";
    console.error(err);
  }
}

// Categorize the URL (simple keyword-based)
function getCategory(url) {
  url = url.toLowerCase();
  if (url.includes("bank") || url.includes("login") || url.includes("account")) return "Banking";
  if (url.includes("shop") || url.includes("cart") || url.includes("amazon")) return "Shopping";
  if (url.includes("apk")) return "APK Download";
  return "General";
}
