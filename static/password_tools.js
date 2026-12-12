// Adds two helpers to EVERY password box on the page (login + signup):
//   1. a "Show / Hide" button, so people can check what they typed
//   2. a "Caps Lock is on" warning — the #1 cause of "my password is right but it says invalid"
document.querySelectorAll('input[type="password"]').forEach(function (input) {
  // the Show/Hide button — type="button" so clicking it does NOT submit the form
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "pw-toggle";
  toggle.textContent = "Show";
  toggle.setAttribute("aria-label", "Show password");

  // the warning — hidden until Caps Lock is detected
  const warning = document.createElement("p");
  warning.className = "caps-warning";
  warning.textContent = "⚠ Caps Lock is on";
  warning.hidden = true;

  // put them right under the password box
  input.insertAdjacentElement("afterend", toggle);
  toggle.insertAdjacentElement("afterend", warning);

  toggle.addEventListener("click", function () {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";       // flip between dots and real letters
    toggle.textContent = showing ? "Show" : "Hide";
    toggle.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  });

  // every key press tells us whether Caps Lock is on
  function checkCapsLock(event) {
    warning.hidden = !(event.getModifierState && event.getModifierState("CapsLock"));
  }
  input.addEventListener("keydown", checkCapsLock);
  input.addEventListener("keyup", checkCapsLock);
  input.addEventListener("blur", function () { warning.hidden = true; });   // left the box → hide it
});
