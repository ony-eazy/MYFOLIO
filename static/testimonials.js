// copies text, then shows "Copied!" on the button for 1.5 seconds
async function copyText(btn, text, fallback) {
  const label = btn.textContent === "Copied!" ? btn.dataset.label : btn.textContent;
  btn.dataset.label = label;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    fallback();                                  // the browser said no
    return;
  }
  btn.textContent = "Copied!";
  setTimeout(() => btn.textContent = label, 1500);
}

// "Copy" button: copies the link in the box right before it
document.querySelectorAll(".request-row .copy-btn").forEach(btn => {
  const box = btn.previousElementSibling;        // the link box
  // fallback: highlight it so they can Ctrl+C
  btn.addEventListener("click", () => copyText(btn, box.value, () => box.select()));
});

// "Copy all" button: one line per open link, e.g. "Sarah from Acme: https://..."
const copyAllBtn = document.getElementById("copyAllBtn");
if (copyAllBtn) {
  copyAllBtn.addEventListener("click", () => {
    const lines = [...document.querySelectorAll(".request-row")].map(row =>
      `${row.querySelector("strong").textContent}: ${row.querySelector(".link-box").value}`);
    copyText(copyAllBtn, lines.join("\n"),
             () => alert("Couldn't copy them all. Please use the Copy button next to each link."));
  });
}

// the button says how many links it will make, and stops you going over the limit
const labels = document.getElementById("labels");
const requestBtn = document.getElementById("requestBtn");
function countNames() {
  const count = labels.value.split("\n").filter(line => line.trim()).length;
  const max = Number(labels.dataset.max);
  requestBtn.textContent = count > 1 ? `Create ${count} links` : "Create link";
  labels.setCustomValidity(count > max ? `You can create up to ${max} links at a time.` : "");
}
labels.addEventListener("input", countNames);
countNames();
