// analyze.js — handles the detail drawer, status updates, and LLM edits

function openDetail(vulnId) {
    const id = parseInt(vulnId, 10);
    const vuln = vulns.find(v => parseInt(v.Vuln_ID, 10) === id);
    if (!vuln) return;

    const e = vuln.enrichment || {};
    const risk = vuln.Risk_Score || 0;

    // Risk pill colour
    let riskColor = "#04ffab";
    if (risk >= 80) {
        riskColor = "#ff4444";
    } else if (risk >= 60) {
        riskColor = "#ff8c00";
    } else if (risk >= 40) {
        riskColor = "#ffb300";
    }

    document.getElementById("drawerTitle").textContent =
        vuln.CVE || "Finding Detail";

    document.getElementById("drawerBody").innerHTML = `
        <div class="drawer-score-row">
            <div class="drawer-score-box">
                <span>CVSS</span>
                <strong>${vuln.CVSS || 0}</strong>
            </div>

            <div class="drawer-score-box">
                <span>EPSS</span>
                <strong>${((e.EPSS_Score || 0) * 100).toFixed(1)}%</strong>
            </div>

            <div class="drawer-score-box">
                <span>KEV</span>
                <strong>${e.KEV_Flag ? "YES" : "NO"}</strong>
            </div>

            <div class="drawer-score-box">
                <span>Risk</span>
                <strong style="color:${riskColor}">${risk}%</strong>
            </div>
        </div>
        <h4>Parser Confidence</h4>
        <div class="drawer-score-row">
            <div class="drawer-score-box">
                <span>Score</span>
                <strong style="color:${(vuln.confidence_data && vuln.confidence_data.score_percent >= 70) ? '#04ffab' : (vuln.confidence_data && vuln.confidence_data.score_percent >= 40) ? '#ffb300' : '#ff4444'}">
                    ${vuln.confidence_data ? vuln.confidence_data.score_percent : "N/A"}%
                </strong>
            </div>
            <div class="drawer-score-box"><span>Level</span><strong>${vuln.confidence_data ? vuln.confidence_data.level : "N/A"}</strong></div>
        </div>
        <p style="color:#29dfff;font-family:monospace;font-size:0.65rem;margin:8px 0;">${vuln.confidence_data ? vuln.confidence_data.explanation : ""}</p>
        <h4>Risk Breakdown</h4>

        <div class="drawer-score-row">
            ${
                vuln.risk_breakdown
                    ? Object.entries(vuln.risk_breakdown).map(([k, v]) => `
                        <div class="drawer-score-box">
                            <span>${k.replace(/_/g, " ")}</span>
                            <strong>+${v}</strong>
                        </div>
                    `).join("")
                    : "<p>No breakdown available.</p>"
            }
        </div>

        <h4>Vulnerability Info</h4>

        <p><strong style="color:#04ffab">CVE:</strong> ${vuln.CVE || "N/A"}</p>
        <p><strong style="color:#04ffab">CWE:</strong> ${vuln.CWE || "N/A"}</p>
        <p><strong style="color:#04ffab">Severity:</strong> ${vuln.Severity}</p>
        <p><strong style="color:#04ffab">Host:</strong> ${vuln.Host}${vuln.Port ? ":" + vuln.Port : ""}</p>
        <p><strong style="color:#04ffab">Service:</strong> ${vuln.Service || "—"}</p>

        <h4>NVD Description</h4>
        <p>${e.NVD_Description || vuln.Description || "No description available."}</p>

        ${
            e.NVD_References
                ? `
                <h4>References</h4>
                <ul>
                    ${e.NVD_References.split(" | ").map(r => `
                        <li>
                            <a href="${r}" target="_blank" rel="noopener">
                                ${r}
                            </a>
                        </li>
                    `).join("")}
                </ul>
            `
                : ""
        }

        <h4>AI Analysis</h4>
        <textarea id="llmSummary" rows="5">${e.LLM_Summary || "No AI summary generated yet."}</textarea>

        <h4>AI Remediation</h4>
        <textarea id="llmRemediation" rows="5">${e.LLM_Remediation || "No remediation generated yet."}</textarea>

        <button
            class="submit-btn"
            style="margin-top:15px;"
            onclick="saveLLM(${id})">
            Save AI Edits
        </button>

        <h4>Analyst Notes</h4>

        <textarea
            id="analystNote"
            rows="4"
            placeholder="Your notes — cross-checks, false-positive reasoning, extra context..."
        ></textarea>

        <button
            class="submit-btn"
            style="margin-top:10px;"
            onclick="saveNote(${id})">
            Save Note
        </button>
    `;

    fetch(`/analyze/get_note?vuln_id=${id}`)
        .then(r => r.json())
        .then(d => {
            const noteBox = document.getElementById("analystNote");
            if (noteBox) {
                noteBox.value = d.note || "";
            }
        });

    document.getElementById("overlay").classList.add("open");
    document.getElementById("drawer").classList.add("open");

    if (window.lucide) {
        lucide.createIcons();
    }
}

function closeDetail() {
    document.getElementById("overlay").classList.remove("open");
    document.getElementById("drawer").classList.remove("open");
}

// Close drawer on Escape key
document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
        closeDetail();
    }
});

// ─────────────────────────────────────────────────────────────
// STATUS UPDATE
// ─────────────────────────────────────────────────────────────

function updateStatus(select) {
    const vulnId = select.dataset.vuln;
    const status = select.value;
    const row = select.closest("tr");

    fetch("/analyze/update_status", {
        method: "POST",
        headers: {
            "Content-Type": "application/x-www-form-urlencoded"
        },
        body: `vuln_id=${vulnId}&status=${encodeURIComponent(status)}`
    })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                flashRow(row, "#04ffab");

                const v = vulns.find(
                    x => parseInt(x.Vuln_ID, 10) === parseInt(vulnId, 10)
                );

                if (v) {
                    v.Status = status;
                }
            } else {
                flashRow(row, "#ff4444");
            }
        })
        .catch(() => flashRow(row, "#ff4444"));
}

// ─────────────────────────────────────────────────────────────
// SAVE LLM EDITS
// ─────────────────────────────────────────────────────────────

function saveLLM(vulnId) {
    const summary = document.getElementById("llmSummary").value;
    const remediation = document.getElementById("llmRemediation").value;

    fetch("/analyze/update_llm", {
        method: "POST",
        headers: {
            "Content-Type": "application/x-www-form-urlencoded"
        },
        body:
            `vuln_id=${vulnId}` +
            `&llm_summary=${encodeURIComponent(summary)}` +
            `&llm_remediation=${encodeURIComponent(remediation)}`
    })
        .then(r => r.json())
        .then(data => {

            if (data.success) {

                const v = vulns.find(
                    x => parseInt(x.Vuln_ID, 10) === parseInt(vulnId, 10)
                );

                if (v && v.enrichment) {
                    v.enrichment.LLM_Summary = summary;
                    v.enrichment.LLM_Remediation = remediation;
                }

                showDrawerToast("Saved");
            } else {
                showDrawerToast("Save failed", true);
            }
        })
        .catch(() => showDrawerToast("Save failed", true));
}

// ─────────────────────────────────────────────────────────────
// SAVE ANALYST NOTE
// ─────────────────────────────────────────────────────────────

function saveNote(vulnId) {

    const note = document.getElementById("analystNote").value;

    fetch("/analyze/save_note", {
        method: "POST",
        headers: {
            "Content-Type": "application/x-www-form-urlencoded"
        },
        body: `vuln_id=${vulnId}&note=${encodeURIComponent(note)}`
    })
        .then(r => r.json())
        .then(data => {
            showDrawerToast(data.success ? "Note saved" : "Failed", !data.success);
        })
        .catch(() => showDrawerToast("Failed", true));
}

// ─────────────────────────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────────────────────────

function flashRow(row, color) {

    if (!row) return;

    row.style.transition = "background 0.2s";
    row.style.background = color + "22";

    setTimeout(() => {
        row.style.background = "";
    }, 800);
}

function showDrawerToast(msg, isError = false) {

    const existing = document.getElementById("drawerToast");

    if (existing) {
        existing.remove();
    }

    const toast = document.createElement("div");

    toast.id = "drawerToast";
    toast.textContent = msg;

    Object.assign(toast.style, {
        position: "fixed",
        bottom: "30px",
        right: "30px",
        padding: "12px 20px",
        background: isError ? "#ff444422" : "#04ffab22",
        border: `1px solid ${isError ? "#ff4444" : "#04ffab"}`,
        color: isError ? "#ff4444" : "#04ffab",
        fontFamily: '"Press Start 2P", monospace',
        fontSize: "0.6rem",
        zIndex: "9999"
    });

    document.body.appendChild(toast);

    setTimeout(() => {
        toast.remove();
    }, 2500);
}