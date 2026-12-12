// "Discord: name ⧉ Copy" — Discord has no profile links, so visitors copy the username instead
document.querySelectorAll(".discord-copy").forEach(function (btn) {
  btn.addEventListener("click", async function () {
    const label = btn.querySelector(".copy-label");
    try {
      await navigator.clipboard.writeText(btn.dataset.copy);   // data-copy="..." in the HTML
      label.textContent = "✓ Copied";
    } catch {
      label.textContent = "Copy failed";
    }
    setTimeout(function () { label.textContent = "⧉ Copy"; }, 1500);
  });
});