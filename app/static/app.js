// SelfFile: kleine Helfer ohne Inline-Skript (CSP erlaubt nur 'self').
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
    el.addEventListener("change", function () { el.form.submit(); });
  });
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("click", function (ev) {
      if (!window.confirm(el.getAttribute("data-confirm"))) ev.preventDefault();
    });
  });
  var nf = document.querySelector("[data-newfriend]");
  var nn = document.querySelector("[data-newname]");
  if (nf && nn) {
    var sync = function () {
      var isNew = nf.value === "new";
      nn.hidden = !isNew;
      nn.required = isNew;
    };
    nf.addEventListener("change", sync);
    sync();
  }
  // Link mit eingebautem Passwort (#pw=...): Feld fuellen, Passwort aus der
  // Adresszeile/Verlauf entfernen und absenden. Der Teil nach # geht nie an den Server.
  var lf = document.querySelector("[data-linkform]");
  if (lf && location.hash.indexOf("#pw=") === 0) {
    var pw = decodeURIComponent(location.hash.slice(4));
    history.replaceState(null, "", location.pathname);
    var inp = lf.querySelector("input[name=password]");
    if (inp && pw) { inp.value = pw; lf.submit(); }
  }
  // Kopieren: navigator.clipboard gibt es nur bei https - die Verwaltung laeuft
  // aber per http im Heimnetz. Darum Ausweichweg ueber ein unsichtbares Textfeld.
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-1000px";
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      ok ? resolve() : reject();
    });
  }
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    var label = btn.innerHTML;
    btn.addEventListener("click", function () {
      var direct = btn.getAttribute("data-copy-text");
      var src = direct === null ? document.getElementById(btn.getAttribute("data-copy")) : null;
      var text = direct !== null ? direct : (src ? src.textContent.trim() : "");
      if (!text) return;
      copyText(text).then(function () {
        btn.classList.add("copied");
        btn.innerHTML = btn.getAttribute("data-done") || "✓";
        setTimeout(function () { btn.classList.remove("copied"); btn.innerHTML = label; }, 1600);
      }, function () {
        // Letzter Ausweg: Text markieren, damit man ihn per Strg+C kopieren kann.
        if (src && window.getSelection) {
          var r = document.createRange(); r.selectNodeContents(src);
          var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
        }
      });
    });
  });
  // Gewaehlten Dateinamen in der Ablagefläche anzeigen
  document.querySelectorAll("[data-filepick]").forEach(function (inp) {
    inp.addEventListener("change", function () {
      var lbl = inp.closest("label").querySelector("[data-filename]");
      if (lbl && inp.files && inp.files[0]) lbl.textContent = inp.files[0].name;
    });
  });
  // Passwort anzeigen/verbergen (Teilen-Links)
  document.querySelectorAll("[data-reveal]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = document.getElementById(btn.getAttribute("data-reveal"));
      if (el) el.hidden = !el.hidden;
    });
  });
  // Einstellungs-Menue schliessen, wenn daneben geklickt wird
  document.addEventListener("click", function (ev) {
    document.querySelectorAll("details.menu[open]").forEach(function (d) {
      if (!d.contains(ev.target)) d.removeAttribute("open");
    });
  });
});
