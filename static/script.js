// script.js - sends the message to Flask (/analyze) and shows the result without reloading.
const msgBox = document.getElementById("message");
const btn = document.getElementById("check");
const errorBox = document.getElementById("error");
const resultBox = document.getElementById("result");

// An emoji and a colour-friendly meaning for each rule
const ICONS = {
  urgent_language: "⏰", contains_link: "🔗", suspicious_link: "⚠️",
  sensitive_request: "🔑", payment_request: "💸", prize_claim: "🎁",
  fake_job: "💼", threat_impersonation: "🚨", combination: "🔥",
  brand_offer: "🏷️", money_lure: "📈", fee_or_penalty: "🧾", account_problem: "🔒",
  good_news: "🎉", contact_request: "📞", info_request: "🪪", personal_plea: "🆘", action_floor: "🛑",
};
const COLORS = { "Low Risk": "#13b981", "Suspicious": "#ff9f1c", "High Risk": "#ef3b5c" };
const VERDICTS = {
  "Low Risk": "No common scam signs found, but stay careful.",
  "Suspicious": "Some warning signs found. Be careful and verify first.",
  "High Risk": "Many scam signs found. Do not click or reply!",
};

const reportBtn = document.getElementById("reportbtn");
const reportMsg = document.getElementById("reportmsg");
const reportBar = document.getElementById("reportbar");
let lastMessage = "";

// "Report this scam" button: saves the checked message in the reports table
reportBtn.addEventListener("click", async () => {
  reportBtn.disabled = true;
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: lastMessage }),
    });
    reportMsg.textContent = res.ok ? "\u2705 Reported. Thank you for helping others!" : "Could not report this message.";
  } catch (err) {
    reportMsg.textContent = "Could not reach the server.";
    reportBtn.disabled = false;
  }
});

document.getElementById("clear").addEventListener("click", () => {
  msgBox.value = "";
  errorBox.textContent = "";
  resultBox.classList.add("hidden");
  document.getElementById("example").value = "";
  msgBox.focus();
});

document.getElementById("example").addEventListener("change", (e) => { msgBox.value = e.target.value; });

function fillSimple(id, items) {
  const ul = document.getElementById(id);
  ul.innerHTML = "";
  items.forEach((text) => {
    const li = document.createElement("li");
    li.textContent = text;        // textContent (not innerHTML) keeps it safe from XSS
    ul.appendChild(li);
  });
}

function fillReasons(indicators) {
  const ul = document.getElementById("reasons");
  ul.innerHTML = "";
  if (!indicators.length) {
    const li = document.createElement("li");
    li.textContent = "✅ No common scam indicators found.";
    ul.appendChild(li);
    return;
  }
  indicators.forEach((i) => {
    const li = document.createElement("li");
    const ic = document.createElement("span"); ic.className = "ic"; ic.textContent = ICONS[i.rule] || "•";
    const box = document.createElement("div");
    box.textContent = i.description;
    if (i.evidence) { const s = document.createElement("small"); s.textContent = "Found: " + i.evidence; box.appendChild(s); }
    const pts = document.createElement("span"); pts.className = "pts"; pts.textContent = "+" + i.points;
    li.append(ic, box, pts);
    ul.appendChild(li);
  });
}

btn.addEventListener("click", async () => {
  errorBox.textContent = "";
  btn.disabled = true;
  btn.textContent = "Checking...";
  try {
    const res = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: msgBox.value }),
    });
    const data = await res.json();
    if (!res.ok) { errorBox.textContent = data.error; resultBox.classList.add("hidden"); return; }

    const level = document.getElementById("level");
    level.textContent = data.level;
    level.className = "badge " + data.level.replace(" ", "").toLowerCase();
    document.getElementById("verdict-text").textContent = VERDICTS[data.level];
    document.getElementById("score").textContent = data.score;
    document.getElementById("lang").textContent = "Language: " + data.language;
    document.getElementById("caution").classList.toggle("hidden", data.level !== "Low Risk");
    resultBox.style.setProperty("--c", COLORS[data.level]);
    resultBox.style.setProperty("--pct", data.score);

    fillReasons(data.indicators);
    fillSimple("tips", data.tips);
    lastMessage = msgBox.value;
    reportMsg.textContent = "";
    reportBtn.disabled = false;
    reportBar.style.display = data.level === "Low Risk" ? "none" : "flex";   // only offer reporting for risky messages
    resultBox.classList.remove("hidden");
    resultBox.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    errorBox.textContent = "Could not reach the server. Is the app running?";
  } finally {
    btn.disabled = false;
    btn.textContent = "🔍 Check Message";
  }
});
