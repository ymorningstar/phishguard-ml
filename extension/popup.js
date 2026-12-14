const API = "http://127.0.0.1:8090/v1/check";

const decisionEl = document.getElementById("decision");
const scoreEl = document.getElementById("score");
const reasonsEl = document.getElementById("reasons");
const urlEl = document.getElementById("url");

function render(url, verdict) {
  decisionEl.className = verdict.decision;
  decisionEl.textContent = verdict.decision.toUpperCase();
  scoreEl.textContent = `score ${verdict.score.toFixed(3)} · model ${verdict.model_probability.toFixed(3)} · rules ${verdict.rule_risk.toFixed(2)}`;
  reasonsEl.replaceChildren();
  for (const reason of verdict.reasons) {
    const item = document.createElement("li");
    item.textContent = reason;
    reasonsEl.appendChild(item);
  }
}

async function main() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab && tab.url;
  if (!url || !/^https?:\/\//i.test(url)) {
    urlEl.textContent = url || "No active page";
    decisionEl.textContent = "Not a web page";
    return;
  }
  urlEl.textContent = url;
  try {
    const response = await fetch(API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    render(url, payload.results[0]);
  } catch {
    decisionEl.className = "error";
    decisionEl.textContent = "Local service unreachable";
    scoreEl.textContent = "Start it with: phishguard serve";
  }
}

main();
