const scanButton = document.getElementById("scan-button");
const urlInput = document.getElementById("url-input");
const scanMessage = document.getElementById("scan-message");
const resultsBox = document.getElementById("results-box");
const resultsList = document.getElementById("results-list");

scanButton.addEventListener("click", async () => {
    let url = urlInput.value.trim();

    if (!url) {
        alert("Enter a website URL");
        return;
    }

    // Add https automatically if missing
    if (url.startsWith("www.")) {
        url = "https://" + url;
    }

    // quick validity check
    try {
        new URL(url);
    } catch {
        alert("Enter a valid URL");
        return;
    }

    // show scanning UI
    resultsList.innerHTML = "";
    scanMessage.classList.remove("hidden");
    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url })
        });

        if (!response.ok) {
            throw new Error("Backend error: " + response.status);
        }

        const data = await response.json();

        // Save results to localStorage and redirect
        localStorage.setItem("scanResults", JSON.stringify(data));
        localStorage.setItem("scanUrl", url);
        
        // Redirect to results page
        window.location.href = "/results";
    } catch (err) {
        console.error(err);
        scanMessage.classList.add("hidden");
        scanButton.disabled = false;
        scanButton.textContent = "Scan";
        resultsBox.classList.remove("hidden");
        resultsList.innerHTML = `<p style="color:#f87171">Failed to scan: ${err.message}</p>`;
    }
});
