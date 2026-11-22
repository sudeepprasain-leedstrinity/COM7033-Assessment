

// ask for confirmation before submitting forms marked with data-confirm
document.addEventListener("submit", function (event) {
  var message = event.target.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

document.addEventListener("click", function (event) {
  var target = event.target;

  // open a shared pop-up form using the button's action, title and pre-selected value
  var opener = target.closest("[data-dialog]");
  if (opener) {
    var dialog = document.getElementById(opener.getAttribute("data-dialog"));
    dialog.querySelector("form").setAttribute("action", opener.getAttribute("data-action"));
    var label = dialog.querySelector("[data-fill]");
    if (label) { label.textContent = opener.getAttribute("data-title") || ""; }
    var field = dialog.querySelector("[data-prefill]");
    if (field) {
      field.value = opener.getAttribute("data-value") || "";
      if (field.tagName === "SELECT" && field.selectedIndex === -1) { field.selectedIndex = 0; }
    }
    dialog.showModal();
    return;
  }
  if (target.closest("[data-close]")) { target.closest("dialog").close(); return; }
  if (target.tagName === "DIALOG") { target.close(); return; }   // click on the dark background

  // open the linked page when clicking a table row marked with data-href
  var row = target.closest("tr[data-href]");
  if (row && !target.closest("a, button, form")) {
    window.location.href = row.getAttribute("data-href");
  }

  // close the account menu when clicking outside it
  document.querySelectorAll("details.menu[open]").forEach(function (menu) {
    if (!menu.contains(target)) { menu.removeAttribute("open"); }
  });
});
