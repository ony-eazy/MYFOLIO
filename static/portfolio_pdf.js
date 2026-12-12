// the button, for anyone who closed the print window and wants it again
document.getElementById("savePdf").addEventListener("click", function () {
  window.print();
});

// open the print window once everything (including photos) has loaded
window.addEventListener("load", function () {
  window.print();
});