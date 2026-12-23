"use strict";

const STORAGE_KEY = "sentinel-studio-findings-v1";
const JOB_KEY = "sentinel-studio-assessment-v1";
const WEIGHTS = { Critical: 10, High: 7, Medium: 4, Low: 2, Informational: 0 };
const STATES = ["Open", "In progress", "Resolved", "Risk accepted"];
const CLOSED = ["Resolved", "Risk accepted"];

// The sample assessment. Northstar and everything in it are made up. The scope, the attack path and the coverage
// in index.html describe Northstar as well, so they show with the sample alone.
const sampleJob = { name: "Northstar Security Review", sample: true };
const sampleFindings = [
  {
    id: "F-001", title: "Sessions stay open longer than the policy allows", severity: "High", asset: "portal.northstar.example",
    status: "Open", owner: "Identity Team", tags: ["session", "authentication", "OWASP"],
    impact: "A session that stays open gives more time to whoever finds a lost or unattended device. They would still need a device that is already signed in.",
    evidence: "The test account was still signed in after the 12 hours the policy allows. No session tokens or personal data were kept.",
    remediation: "Set an absolute limit and an idle limit on the server, end the sessions when something sensitive changes in the account, and ask for the password again before important actions. Check the result on the web and on the API.",
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"]
  },
  {
    id: "F-002", title: "Cloud administrators sign in without phishing-resistant MFA", severity: "Critical", asset: "ns-production",
    status: "In progress", owner: "Cloud Platform", tags: ["identity", "cloud", "MFA"],
    impact: "If the password of an administrator were stolen, a one-time code would not stop a modern phishing page. That account can read, change and switch off everything in the cloud tenant.",
    evidence: "Two emergency administrator accounts accept a one-time password as their second factor. Nobody tried to sign in with them.",
    remediation: "Require passkeys or FIDO2 hardware keys for administrators. Limit the emergency accounts, watch their use, and test the way back in when a key is lost.",
    references: ["https://www.cisa.gov/resources-tools/resources/implementing-phishing-resistant-mfa"]
  },
  {
    id: "F-003", title: "API errors show the names of internal components", severity: "Medium", asset: "api.northstar.example",
    status: "Open", owner: "API Engineering", tags: ["API", "errors", "CWE-209"],
    impact: "The names help an attacker understand how the system is built and choose the next step. The errors held no passwords and no customer records.",
    evidence: "A malformed request came back with the name of a package and of an internal service in the JSON error. The values are covered in the notes.",
    remediation: "Answer every error with a general message and a number to look it up by. Keep the details in server logs that few people can read, and test the error handling where one system meets another.",
    references: ["https://cwe.mitre.org/data/definitions/209.html", "https://owasp.org/API-Security/"]
  },
  {
    id: "F-004", title: "The content security policy trusts too many script sources", severity: "Medium", asset: "portal.northstar.example",
    status: "Risk accepted", owner: "Web Platform", tags: ["browser", "CSP"],
    impact: "If another flaw ever let someone inject a script, this policy would not stop it. On its own it shows no script running and no breach.",
    evidence: "The policy allows a whole content network and inline styles. No injection was tried.",
    remediation: "List the sources the site needs and remove the rest. Use nonces or hashes for scripts, and run the new policy in report-only mode before it is enforced.",
    references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]
  },
  {
    id: "F-005", title: "Accounts of people who left are still active", severity: "High", asset: "id.northstar.example",
    status: "Resolved", owner: "People Operations", tags: ["IAM", "accounts"],
    impact: "Every account nobody needs is one more way in, and it keeps permissions its owner should no longer have.",
    evidence: "Three accounts were active more than 30 days after the end dates of their owners.",
    remediation: "Tie the closing of accounts to the leaving date in the staff system, end open sessions on the same day, and compare the two lists every month. Give each exception an owner and an end date.",
    references: ["https://www.cisecurity.org/controls/account-management"]
  },
  {
    id: "F-006", title: "No contact is published for reporting a security problem", severity: "Low", asset: "portal.northstar.example",
    status: "Open", owner: "Security", tags: ["disclosure", "security.txt"],
    impact: "Someone who finds a problem may not know whom to tell, and the fix waits.",
    evidence: "The address /.well-known/security.txt answers that the page does not exist.",
    remediation: "Publish a security.txt file with an address someone reads, a link to the policy and an expiry date. Decide who receives the reports.",
    references: ["https://www.rfc-editor.org/rfc/rfc9116"]
  },
  {
    id: "F-007", title: "Logs are deleted before an investigation would need them", severity: "Medium", asset: "ns-production",
    status: "In progress", owner: "Detection Team", tags: ["logging", "cloud", "IR"],
    impact: "When an intrusion is found late, the first weeks of it are already gone and the order of events cannot be rebuilt.",
    evidence: "Management events are kept for 30 days, and the incident plan asks for 90.",
    remediation: "Keep the logs as long as the law and the incident plan ask. Store them where they cannot be changed, raise an alert when they stop arriving, and practise getting an old one back.",
    references: ["https://www.cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection"]
  },
  {
    id: "F-008", title: "Some software components have no named owner", severity: "Low", asset: "api.northstar.example",
    status: "Resolved", owner: "AppSec", tags: ["supply chain", "SBOM"],
    impact: "When an advisory comes out nobody knows who should update the component. No vulnerable component was found.",
    evidence: "18% of the direct dependencies had no team beside them in the inventory.",
    remediation: "Name an owner for every service and dependency, build the inventory in the release pipeline, and agree how fast each level of advisory is handled.",
    references: ["https://www.cisa.gov/sbom"]
  }
];

const pathNotes = {
  "Public web portal": "The way in. Being on the internet is not a weakness by itself.",
  "Weak session policy": "A session that stays open too long keeps its access when someone else gets hold of it.",
  "Verbose API errors": "Details in an error message help an attacker plan. They do not give access.",
  "Authenticated account": "The model assumes that a valid session is already in the wrong hands. Nobody tried this during the review.",
  "Sensitive records": "How much can be read depends on what this account is allowed to see.",
  "Account actions": "How much can be changed depends on what the account may do, and on whether sensitive steps ask for the password again."
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const slug = value => value.toLowerCase().replace(/\s+/g, "-");
const isOpen = finding => !CLOSED.includes(finding.status);

let job = loadJob();
let findings = loadFindings();
let currentFindingId = null;
let activeSeverity = "All";
let onPaper = false;

function loadJob() {
  try {
    const stored = JSON.parse(localStorage.getItem(JOB_KEY));
    if (stored && typeof stored.name === "string") return { name: stored.name, sample: stored.sample === true };
  } catch { /* nothing usable is stored, so the sample is shown */ }
  return sampleJob;
}

function loadFindings() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY));
    if (Array.isArray(stored)) return stored;
  } catch { /* nothing usable is stored, so the sample is shown */ }
  return JSON.parse(JSON.stringify(sampleFindings));
}

function saveFindings() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(findings));
    localStorage.setItem(JOB_KEY, JSON.stringify(job));
  } catch {
    say("The browser did not save the change.", true);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function opener(finding) {
  const button = el("button", "", finding.title);
  button.type = "button";
  button.addEventListener("click", event => { event.stopPropagation(); openDrawer(finding.id); });
  return button;
}

/* ---------- overview ---------- */

function renderAll() {
  renderJob();
  renderFindings();
  renderOverview();
  $("#navFindingCount").textContent = findings.filter(isOpen).length;
}

function renderJob() {
  $("#jobName").textContent = job.name;
  $("#jobNote").textContent = job.sample ? "Sample data, all of it made up" : "Kept in this browser alone";
  $("#newJob").textContent = job.sample ? "Start your own" : "Start another";
  $$("[data-sample]").forEach(node => { node.hidden = !job.sample; });
  if (!job.sample && $("#scope.active, #attack.active")) location.hash = "dashboard";
}

function renderOverview() {
  const open = findings.filter(isOpen);
  const score = open.length ? Math.round(open.reduce((sum, f) => sum + (WEIGHTS[f.severity] || 0), 0) / open.length * 10) : 0;
  const level = score >= 75 ? 3 : score >= 50 ? 2 : score >= 25 ? 1 : 0;
  $("#riskScore").textContent = score;
  $("#riskLabel").textContent = ["low", "moderate", "elevated", "critical"][level];
  $("#riskScale").style.setProperty("--at", `${score}%`);
  $$("#riskScale li").forEach((item, index) => item.classList.toggle("here", index === level));
  $("#riskDescription").textContent = open.length
    ? `${open.length} ${open.length === 1 ? "finding is" : "findings are"} open. The score is the mean of their weights: critical\u00a010, high\u00a07, medium\u00a04 and low\u00a02.`
    : findings.length ? "No finding is open." : "Nothing is written down yet.";

  const counts = Object.keys(WEIGHTS).map(severity => [severity, open.filter(f => f.severity === severity).length])
    .filter(([severity, count]) => count || severity !== "Informational");
  const most = Math.max(...counts.map(([, count]) => count), 1);
  $("#severityBars").replaceChildren(...counts.map(([severity, count]) => {
    const row = el("div");
    const track = el("div", "track");
    const fill = el("i", slug(severity));
    fill.style.setProperty("--w", `${count / most * 100}%`);
    track.append(fill);
    row.append(el("span", "", severity), track, el("b", "", count));
    return row;
  }));

  const resolved = findings.filter(f => f.status === "Resolved").length;
  const accepted = findings.filter(f => f.status === "Risk accepted").length;
  [["resolved", resolved], ["accepted", accepted], ["open", open.length]].forEach(([name, count]) => {
    $(`#${name}Count`).textContent = count;
    const piece = $(`#progressBar .${name}`);
    piece.style.flexGrow = count;
    piece.hidden = !count;
  });

  const first = [...open].sort((a, b) => WEIGHTS[b.severity] - WEIGHTS[a.severity]).slice(0, 4).map(finding => {
    const item = el("li");
    item.append(opener(finding), el("b", slug(finding.severity), finding.severity), el("small", "", [finding.id, finding.asset, finding.owner || "no owner yet"].join(", ")));
    return item;
  });
  $("#priorityList").replaceChildren(...(first.length ? first : [el("li", "soft", "Nothing is waiting.")]));
}

/* ---------- register ---------- */

// The paper gets the whole register. A report that leaves out what the filter happens to hide would mislead whoever reads it.
function filteredFindings() {
  if (onPaper) return findings;
  const query = $("#searchInput").value.trim().toLowerCase();
  const status = $("#statusFilter").value;
  return findings.filter(f => {
    const words = [f.id, f.title, f.asset, f.owner, ...(f.tags || [])].join(" ").toLowerCase();
    return (!query || words.includes(query)) &&
      (activeSeverity === "All" || f.severity === activeSeverity) &&
      (status === "All" || f.status === status);
  });
}

function renderFindings() {
  const shown = filteredFindings();
  $("#findingsTable").replaceChildren(...shown.map(finding => {
    const row = el("tr", isOpen(finding) ? "" : "shut");
    const title = el("td");
    title.append(opener(finding), el("small", "", finding.id));
    const severity = el("td");
    severity.append(el("b", slug(finding.severity), finding.severity));
    row.append(title, severity, el("td", "", finding.asset), el("td", "", finding.status), el("td", "", finding.owner || "No owner yet"));
    row.addEventListener("click", () => openDrawer(finding.id));
    return row;
  }));
  $("#resultCount").textContent = `${shown.length} of ${findings.length} findings`;
  $("#emptyState").hidden = shown.length > 0;
  $("#emptyState").textContent = findings.length ? "No finding matches. Try another word, or choose All." : "The register is empty. Press New finding to write the first one.";
  $("#inFull").replaceChildren(...(onPaper ? findings.map(inFull) : []));
}

// The register has one line for each finding, and after it the paper gets each one with its evidence and what to do.
function inFull(finding) {
  const article = el("article");
  const facts = [finding.severity, finding.status, finding.asset, finding.owner || "no owner yet"].join(", ");
  article.append(el("h2", "", `${finding.id} ${finding.title}`), el("p", "facts", facts));
  const parts = [["Impact", finding.impact], ["Evidence", finding.evidence], ["What to do", finding.remediation], ["References", (finding.references || []).join("\n")]];
  parts.filter(([, text]) => text).forEach(([name, text]) => article.append(el("h3", "", name), el("p", "", text)));
  return article;
}

/* ---------- the assessment ---------- */

function openJobForm() {
  $("#jobForm").reset();
  $("#jobWarning").textContent = job.sample
    ? "The register starts empty. The sample goes, with its scope and its attack path, and you can open it again from here."
    : `The ${findings.length === 1 ? "finding" : `${findings.length} findings`} of ${job.name} ${findings.length === 1 ? "leaves" : "leave"} this browser. Export them first if you still need them.`;
  $("#jobWarning").hidden = !job.sample && !findings.length;
  $("#backToSample").hidden = job.sample;
  $("#jobDialog").showModal();
}

function startJob(next, records) {
  job = next;
  findings = records;
  saveFindings();
  renderAll();
  $("#jobDialog").close();
}

/* ---------- one finding ---------- */

function pair(name, value) {
  const line = el("div");
  const what = el("dd");
  what.append(value);
  line.append(el("dt", "", name), what);
  return line;
}

function openDrawer(id) {
  const finding = findings.find(f => f.id === id);
  if (!finding) return;
  currentFindingId = id;
  $("#drawerTitle").textContent = finding.title;
  $("#drawerImpact").textContent = finding.impact;
  $("#drawerEvidence").textContent = finding.evidence;
  $("#drawerRemediation").textContent = finding.remediation;
  const facts = [pair("Number", finding.id), pair("Severity", el("b", slug(finding.severity), finding.severity)), pair("State", finding.status), pair("Asset", finding.asset), pair("Owner", finding.owner || "No owner yet")];
  if ((finding.tags || []).length) facts.push(pair("Tags", finding.tags.join(", ")));
  $("#drawerMeta").replaceChildren(...facts);
  const references = (finding.references || []).map(reference => {
    const item = el("li");
    if (/^https?:\/\//i.test(reference)) {
      const link = el("a", "", reference);
      link.href = reference;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      item.append(link);
    } else item.textContent = reference;
    return item;
  });
  $("#drawerReferences").replaceChildren(...(references.length ? references : [el("li", "", "None written down.")]));
  $("#findingDrawer").showModal();
  $("#findingDrawer .body").scrollTop = 0;
}

function openFindingForm(id = null) {
  const finding = id && findings.find(f => f.id === id);
  $("#findingDrawer").close();
  $("#findingForm").reset();
  $("#findingId").value = finding ? finding.id : "";
  $("#formTitle").textContent = finding ? "Edit the finding" : "New finding";
  if (finding) {
    $("#findingTitle").value = finding.title;
    $("#findingSeverity").value = finding.severity;
    $("#findingStatus").value = finding.status;
    $("#findingAsset").value = finding.asset;
    $("#findingOwner").value = finding.owner || "";
    $("#findingImpact").value = finding.impact;
    $("#findingEvidence").value = finding.evidence;
    $("#findingRemediation").value = finding.remediation;
    $("#findingReferences").value = (finding.references || []).join(", ");
    $("#findingTags").value = (finding.tags || []).join(", ");
  }
  $("#findingDialog").showModal();
  $("#findingTitle").focus();
}

function nextFindingId() {
  const last = findings.reduce((value, finding) => Math.max(value, Number((finding.id.match(/\d+/) || [0])[0])), 0);
  return `F-${String(last + 1).padStart(3, "0")}`;
}

function saveFindingFromForm(event) {
  event.preventDefault();
  const text = id => $(id).value.trim();
  const list = id => text(id).split(",").map(v => v.trim()).filter(Boolean);
  const existing = text("#findingId");
  const record = {
    id: existing || nextFindingId(),
    title: text("#findingTitle"),
    severity: $("#findingSeverity").value,
    status: $("#findingStatus").value,
    asset: text("#findingAsset"),
    owner: text("#findingOwner"),
    impact: text("#findingImpact"),
    evidence: text("#findingEvidence"),
    remediation: text("#findingRemediation"),
    references: list("#findingReferences"),
    tags: list("#findingTags")
  };
  if (existing) findings = findings.map(f => f.id === existing ? record : f);
  else findings.unshift(record);
  saveFindings();
  renderAll();
  $("#findingDialog").close();
  say(existing ? "The finding is changed." : `Saved as ${record.id}.`);
}

function deleteCurrentFinding() {
  if (!currentFindingId) return;
  findings = findings.filter(f => f.id !== currentFindingId);
  saveFindings();
  renderAll();
  $("#confirmDialog").close();
  $("#findingDrawer").close();
  say("The finding is deleted.");
}

/* ---------- files ---------- */

function exportData() {
  const payload = {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    application: "Sentinel Studio",
    disclaimer: "Assessment records only. This file is not the result of a scan and nothing in it was verified by the page.",
    engagement: { name: job.name, sampleData: job.sample },
    findings
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `sentinel-studio-export-${new Date().toISOString().slice(0, 10)}.json`;
  anchor.click();
  URL.revokeObjectURL(url);
  say("The file is in your downloads.");
}

function isFinding(finding) {
  return finding && typeof finding === "object" &&
    ["id", "title", "asset", "impact", "evidence", "remediation"].every(key => typeof finding[key] === "string") &&
    Object.keys(WEIGHTS).includes(finding.severity) && STATES.includes(finding.status);
}

function importData(file) {
  if (!file) return;
  if (file.size > 2_000_000) { say("The file is larger than 2 MB, so it was not read.", true); return; }
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(reader.result);
      const records = Array.isArray(parsed) ? parsed : parsed.findings;
      if (!Array.isArray(records) || !records.every(isFinding)) throw new Error("not an export");
      const strings = value => Array.isArray(value) ? value.filter(v => typeof v === "string") : [];
      findings = records.map((record, index) => ({
        ...record,
        id: record.id || `F-${String(index + 1).padStart(3, "0")}`,
        owner: typeof record.owner === "string" ? record.owner : "",
        tags: strings(record.tags),
        references: strings(record.references)
      }));
      // an export carries the name of its assessment, and a plain list takes the name of its file
      const from = parsed.engagement;
      job = from && typeof from.name === "string" ? { name: from.name.slice(0, 80), sample: from.sampleData === true } : { name: file.name.replace(/\.json$/i, "").slice(0, 80), sample: false };
      saveFindings();
      renderAll();
      say(`${findings.length} ${findings.length === 1 ? "finding is" : "findings are"} read from the file.`);
    } catch {
      say("This is not a file that Sentinel Studio exported.", true);
    } finally {
      $("#fileInput").value = "";
    }
  };
  reader.onerror = () => say("The file could not be read.", true);
  reader.readAsText(file);
}

function say(message, wrong = false) {
  const line = el("p", wrong ? "wrong" : "", message);
  $("#toastRegion").append(line);
  setTimeout(() => line.remove(), 3800);
}

/* ---------- moving around ---------- */

function showView() {
  const wanted = location.hash.slice(1);
  const view = $$(".view").find(v => v.id === wanted && (job.sample || !["scope", "attack"].includes(wanted))) || $("#dashboard");
  if (view.classList.contains("active")) return;
  $$(".view").forEach(v => v.classList.toggle("active", v === view));
  $$("#views a").forEach(link => {
    if (link.dataset.view === view.id) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  scrollTo(0, 0);
  $("h1", view).focus({ preventScroll: true });
}

function initializeEvents() {
  addEventListener("hashchange", showView);
  $("#searchInput").addEventListener("input", renderFindings);
  $("#statusFilter").addEventListener("change", renderFindings);
  $$("[data-severity]").forEach(button => button.addEventListener("click", () => {
    activeSeverity = button.dataset.severity;
    $$("[data-severity]").forEach(item => item.setAttribute("aria-pressed", String(item === button)));
    renderFindings();
  }));
  $("#newFinding").addEventListener("click", () => openFindingForm());
  $("#editFinding").addEventListener("click", () => openFindingForm(currentFindingId));
  $("#findingForm").addEventListener("submit", saveFindingFromForm);
  $("#deleteFinding").addEventListener("click", () => $("#confirmDialog").showModal());
  $("#confirmDelete").addEventListener("click", deleteCurrentFinding);
  $$("[data-close]").forEach(button => button.addEventListener("click", () => button.closest("dialog").close()));
  $("#findingDrawer").addEventListener("click", event => { if (event.target === event.currentTarget) event.currentTarget.close(); });
  $("#newJob").addEventListener("click", openJobForm);
  $("#jobForm").addEventListener("submit", event => { event.preventDefault(); startJob({ name: $("#jobInput").value.trim() || "Security assessment", sample: false }, []); });
  $("#backToSample").addEventListener("click", () => startJob(sampleJob, JSON.parse(JSON.stringify(sampleFindings))));
  $("#exportButton").addEventListener("click", exportData);
  $("#importButton").addEventListener("click", () => $("#fileInput").click());
  $("#fileInput").addEventListener("change", event => importData(event.target.files[0]));
  $("#printButton").addEventListener("click", () => window.print());
  [["beforeprint", true], ["afterprint", false]].forEach(([event, value]) => addEventListener(event, () => { onPaper = value; renderFindings(); }));
  $$("[data-node]").forEach(node => node.addEventListener("click", () => {
    $$("[data-node]").forEach(item => item.setAttribute("aria-pressed", String(item === node)));
    $("#pathExplanation").replaceChildren(el("h2", "", node.dataset.node), el("p", "", pathNotes[node.dataset.node]));
  }));
}

document.documentElement.classList.add("js");
initializeEvents();
renderAll();
showView();
