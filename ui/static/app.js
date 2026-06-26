/* Honeypot dashboard client: streams events/alerts over Socket.IO and renders the
   live table, KPI counters, top-N panels, alert feed, and an origin map. */
(function () {
  "use strict";

  var MAX_ROWS = 200;
  var map, markerLayer;
  var seenPoints = {};

  function initMap() {
    map = L.map("map", { worldCopyJump: true, attributionControl: false })
      .setView([20, 0], 2);
    L.tileLayer(
      "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png",
      { maxZoom: 10, subdomains: "abcd" }
    ).addTo(map);
    markerLayer = L.layerGroup().addTo(map);
  }

  function el(id) { return document.getElementById(id); }

  function fmtTime(ts) {
    var d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour12: false });
  }

  function detailFor(ev) {
    var d = ev.data || {};
    if (ev.event === "command") return d.command || "";
    if (ev.event === "login")
      return (d.username || "") + ":" + (d.password || "");
    if (ev.event === "request")
      return (d.method || "") + " " + (d.path || "");
    return "";
  }

  function originFor(ev) {
    var g = ev.geo || {};
    if (!g.country || g.country === "Unknown") return "?";
    return (g.country_code && g.country_code !== "LO")
      ? g.country + " (" + g.country_code + ")"
      : g.country;
  }

  function addRow(ev, animate) {
    var tbody = el("events");
    var tr = document.createElement("tr");
    if (animate) tr.className = "new";
    var detailClass = ev.event === "login" ? "evt-login"
      : ev.event === "command" ? "evt-command" : "";
    tr.innerHTML =
      "<td class='mono-muted'>" + fmtTime(ev.ts) + "</td>" +
      "<td><span class='tag " + ev.service + "'>" + ev.service + "</span></td>" +
      "<td>" + ev.event + "</td>" +
      "<td>" + ev.src_ip + "</td>" +
      "<td class='mono-muted'>" + originFor(ev) + "</td>" +
      "<td class='" + detailClass + "'>" + escapeHtml(detailFor(ev)) + "</td>";
    tbody.insertBefore(tr, tbody.firstChild);
    while (tbody.children.length > MAX_ROWS) tbody.removeChild(tbody.lastChild);
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function addAlert(a, animate) {
    var ul = el("alerts");
    var li = document.createElement("li");
    li.innerHTML =
      "<span class='atime'>" + fmtTime(a.ts) + "</span>" +
      "<span class='akind'>" + a.kind.replace(/_/g, " ") + "</span><br>" +
      "<span class='adetail'>" + escapeHtml(a.detail) + "</span>";
    ul.insertBefore(li, ul.firstChild);
    while (ul.children.length > 50) ul.removeChild(ul.lastChild);
  }

  function renderTop(id, rows) {
    var ul = el(id);
    ul.innerHTML = "";
    (rows || []).forEach(function (r) {
      var li = document.createElement("li");
      li.innerHTML = "<span class='v'>" + escapeHtml(r.value === null ? "-" : r.value) +
        "</span><span class='c'>" + r.count + "</span>";
      ul.appendChild(li);
    });
  }

  function renderStats(s) {
    if (!s || s.total === undefined) return;
    el("kpi-events").textContent = s.total;
    el("kpi-ips").textContent = s.unique_ips;
    el("kpi-alerts").textContent = s.alerts;
    var per = s.per_service || {};
    el("kpi-ssh").textContent = per.ssh || 0;
    el("kpi-http").textContent = per.http || 0;
    el("kpi-ftp").textContent = per.ftp || 0;
    renderTop("top-ips", s.top_ips);
    renderTop("top-usernames", s.top_usernames);
    renderTop("top-passwords", s.top_passwords);
    renderTop("top-commands", s.top_commands);
    renderTop("countries", s.countries);
    renderMarkers(s.geo_points);
  }

  function renderMarkers(points) {
    (points || []).forEach(function (p) {
      if (p.lat == null || p.lon == null) return;
      if (seenPoints[p.src_ip]) return;
      seenPoints[p.src_ip] = true;
      L.circleMarker([p.lat, p.lon], {
        radius: 6, color: "#38e1b0", fillColor: "#38e1b0",
        fillOpacity: 0.7, weight: 1
      }).bindPopup(p.src_ip + "<br>" + (p.country || "")).addTo(markerLayer);
    });
  }

  function setStatus(running) {
    el("status-dot").className = "dot" + (running ? " live" : "");
  }

  function refreshStatus() {
    fetch("/api/status").then(function (r) { return r.json(); })
      .then(function (j) {
        setStatus(j.running);
        el("services").textContent = (j.services || []).join("   ");
      });
  }

  // -- wire up ---------------------------------------------------------------

  initMap();
  refreshStatus();

  var socket = io();

  socket.on("snapshot", function (snap) {
    el("events").innerHTML = "";
    (snap.events || []).forEach(function (ev) { addRow(ev, false); });
    (snap.alerts || []).forEach(function (a) { addAlert(a, false); });
    renderStats(snap.stats);
  });
  socket.on("event", function (ev) { addRow(ev, true); });
  socket.on("alert", function (a) { addAlert(a, true); });
  socket.on("stats", renderStats);

  el("btn-start").addEventListener("click", function () {
    fetch("/honeypot/start", { method: "POST" }).then(refreshStatus);
  });
  el("btn-stop").addEventListener("click", function () {
    fetch("/honeypot/stop", { method: "POST" }).then(function () {
      setStatus(false);
    });
  });

  setInterval(refreshStatus, 5000);
})();
