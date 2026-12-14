// Queries the local phishguard service for the active tab and badges the icon.
// No browsing data leaves the machine: the request goes to 127.0.0.1 only.

const API = "http://127.0.0.1:8090/v1/check";

const BADGES = {
  block: { text: "!", color: "#c62828", title: "PhishGuard: likely phishing" },
  review: { text: "?", color: "#ef6c00", title: "PhishGuard: suspicious link" },
  allow: { text: "", color: "#2e7d32", title: "PhishGuard: no spoofing signals" },
  error: { text: "–", color: "#616161", title: "PhishGuard: local service unreachable" },
};

async function classify(tabId, url) {
  if (!/^https?:\/\//i.test(url || "")) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  try {
    const response = await fetch(API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    const verdict = payload.results[0];
    const badge = BADGES[verdict.decision] || BADGES.error;
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({ tabId, title: badge.title });
  } catch {
    await chrome.action.setBadgeText({ tabId, text: BADGES.error.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: BADGES.error.color });
    await chrome.action.setTitle({ tabId, title: BADGES.error.title });
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) classify(tabId, tab.url);
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId);
  if (tab.url) classify(tabId, tab.url);
});
