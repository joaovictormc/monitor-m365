// Encerra a sessão depois de um tempo sem uso. O servidor também confere (SESSION_IDLE_MINUTES); este script
// avisa 1 minuto antes, mantém a sessão viva enquanto a pessoa usa o painel e leva para a tela de entrada.
(function () {
  "use strict";
  var idleMs = Number(document.body.dataset.idleSeconds) * 1000;
  if (!idleMs) return;

  var WARN_MS = Math.min(60000, idleMs / 2);   // aviso 1 minuto antes (ou metade do prazo, se for muito curto)
  var PING_EVERY_MS = 60000;                    // avisa o servidor no máximo uma vez por minuto
  var warning = document.getElementById("idle-warning");
  var left = document.getElementById("idle-left");
  var lastActivity = Date.now();
  var lastPing = Date.now();
  var leaving = false;

  function csrf() {
    try { return JSON.parse(document.body.getAttribute("hx-headers"))["X-CSRF-Token"]; } catch (e) { return ""; }
  }

  function post(url) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "X-CSRF-Token": csrf(), "X-Requested-With": "fetch" } });
  }

  function goToLogin(reason) {
    if (leaving) return;
    leaving = true;
    window.location.replace("/login?motivo=" + reason);
  }

  function ping() {
    lastPing = Date.now();
    post("/auth/keepalive").then(function (r) { if (r.status === 401) goToLogin("inatividade"); }, function () {});
  }

  function onActivity() {
    var now = Date.now();
    if (now - lastActivity < 1000) return;       // não reage a cada pixel do mouse
    if (warning && !warning.hidden) return;      // com o aviso aberto, só o botão renova
    lastActivity = now;
    if (now - lastPing > PING_EVERY_MS) ping();
  }

  ["mousemove", "mousedown", "keydown", "scroll", "touchstart"].forEach(function (name) {
    window.addEventListener(name, onActivity, { passive: true });
  });

  var button = document.getElementById("idle-continue");
  if (button) {
    button.addEventListener("click", function () {
      lastActivity = Date.now();
      warning.hidden = true;
      ping();
    });
  }

  function label(ms) {
    var seconds = Math.max(1, Math.ceil(ms / 1000));
    return seconds >= 60 ? "1 minuto" : seconds + (seconds === 1 ? " segundo" : " segundos");
  }

  // Confere com o relógio (e não com um contador): aba em segundo plano e computador suspenso também contam
  setInterval(function () {
    var remaining = idleMs - (Date.now() - lastActivity);
    if (remaining <= 0) {
      post("/auth/expire").then(function () { goToLogin("inatividade"); }, function () { goToLogin("inatividade"); });
    } else if (remaining <= WARN_MS && warning) {
      left.textContent = label(remaining);
      if (warning.hidden) { warning.hidden = false; button.focus({ preventScroll: true }); }
    }
  }, 1000);
})();
