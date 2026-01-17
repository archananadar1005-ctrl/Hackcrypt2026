// Load and display scan results
document.addEventListener("DOMContentLoaded", () => {
    const scanData = localStorage.getItem("scanResults");
    const scanUrl = localStorage.getItem("scanUrl");

    if (!scanData || !scanUrl) {
        document.getElementById("results-list").innerHTML =
            "<p>No scan results found. <a href='/'>Go back and run a scan.</a></p>";
        return;
    }

    // Display the scanned URL
    document.getElementById("scanned-url").textContent = "Scanned: " + scanUrl;

    const data = JSON.parse(scanData);
    const results = data.results || [];

    // Summary stats
    const highCount = results.filter(r => r.severity === "High" || r.severity === "Critical").length;
    const mediumCount = results.filter(r => r.severity === "Medium").length;
    const lowCount = results.filter(r => r.severity === "Low").length;

    document.getElementById("scan-summary").innerHTML =
        `Found <strong>${results.length}</strong> issues: ` +
        `<span class="severity-badge severity-high">${highCount} High</span> ` +
        `<span class="severity-badge severity-medium">${mediumCount} Medium</span> ` +
        `<span class="severity-badge severity-low">${lowCount} Low</span>`;

    // Display each result
    const resultsList = document.getElementById("results-list");
    resultsList.innerHTML = "";

    // Details panel elements
    const details = document.getElementById("vuln-details");
    const titleEl = document.getElementById("vuln-title");
    const sevEl = document.getElementById("vuln-severity");
    const confEl = document.getElementById("vuln-confidence");
    const endpointEl = document.getElementById("vuln-endpoint");
    const detailEl = document.getElementById("vuln-detail");
    const remedEl = document.getElementById("vuln-remediation");
    const evidEl = document.getElementById("vuln-evidence");
    const reqEl = document.getElementById("vuln-request");


    results.forEach(r => {
        const item = document.createElement("div");
        item.className = "result-item";
        
        // Add vulnerable, secure, or info class based on status
        if (r.status === "Vulnerable" || r.status === "Suspicious" || r.status === "Error") {
            item.classList.add("vulnerable");
        } else if (r.status === "Secure" || r.status === "OK" || r.status === "Present") {
            item.classList.add("secure");
        } else if (r.status === "Not checked") {
            item.classList.add("info");
        }

        let severityClass = "info";
        if (r.severity) {
            const sev = r.severity.toLowerCase();
            if (sev === "critical" || sev === "high") severityClass = "high";
            else if (sev === "medium") severityClass = "medium";
            else if (sev === "low") severityClass = "low";
        }

        let severityBadge = "";
        if (r.severity) {
            severityBadge = `<span class="severity-badge severity-${severityClass}">${r.severity}</span>`;
        }

        let owasp = "";
        if (r.owasp && r.owasp.length > 0) {
            owasp = `<div class="result-meta">📋 OWASP: ${r.owasp.join(", ")}</div>`;
        }

        let cvss = "";
        if (r.cvss_score) {
            cvss = `<div class="result-meta">📊 CVSS: ${r.cvss_score} (${r.cvss_rating || ""})</div>`;
        }

        item.innerHTML = `
            <div class="result-title">${r.item}</div>
            <div class="result-detail"><strong>Status:</strong> ${r.status}</div>
            <div class="result-detail"><strong>Category:</strong> ${r.category}</div>
            <div class="result-detail">${r.detail}</div>
            ${cvss}
            ${owasp}
            ${severityBadge}
        `;

        // On click, show details panel
        item.addEventListener("click", () => {
           titleEl.textContent = r.item || "Vulnerability";
            sevEl.textContent = `Severity: ${r.severity || "Unknown"}  |  Status: ${r.status || "Unknown"}`;
            confEl.textContent = `Confidence: ${r.confidence || "Medium"}`;
            endpointEl.textContent = `Endpoint: ${r.endpoint || "N/A"}  (${r.method || "N/A"})`;
            detailEl.textContent = r.detail || "";
            remedEl.textContent = `How to fix: ${r.remediation || "No remediation advice available."}`;
            evidEl.textContent = r.evidence ? `Evidence: ${r.evidence}` : "";
            reqEl.textContent = r.request || r.request_sample || "";

            details.style.display = "block";
            details.scrollIntoView({ behavior: "smooth", block: "start" });

        });

        resultsList.appendChild(item);
    });
});
