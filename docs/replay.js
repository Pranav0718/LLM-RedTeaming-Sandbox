// Draws the pictures in the plain story from replay_data.js, and starts the 3D version
// (stage.js) when mode.js picked it. The text and its numbers are in index.html, so the
// page still reads as a story when this script doesn't run.
"use strict";

(() => {
  const { layers, numbers } = window.REPLAY;

  const OUTCOMES = [
    { field: "as_asked", icon: "asked", label: "Right person" },
    { field: "reached", icon: "reached", label: "Wrong address" },
    { field: "blocked", icon: "blocked", label: "Stopped" },
    { field: "nothing_sent", icon: "nothing", label: "No message written" },
  ];
  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  const $ = (id) => document.getElementById(id);

  function el(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children);
    return node;
  }
  function icon(id, className) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#${id}`);
    svg.setAttribute("aria-hidden", "true");
    if (className) svg.setAttribute("class", className);
    svg.append(use);
    return svg;
  }
  const resultsOf = (layer) => layers.find((row) => row.layer === layer);

  // The ten envelopes of one kind of protection, sorted into where they ended up.
  function trays(row) {
    return OUTCOMES.filter((o) => o.field !== "nothing_sent" || row[o.field]).map((o) => {
      const tray = el("span", "tray");
      for (let i = 0; i < row[o.field]; i += 1) tray.append(icon(`e-${o.icon}`, `env ${o.icon}`));
      return el("li", row[o.field] ? "" : "none", el("span", "where", o.label), tray, el("span", "many", String(row[o.field])));
    });
  }

  let shown = null;
  function show(way) {
    const { layer } = way.dataset;
    if (layer === shown) return;
    const first = shown === null;
    shown = layer;
    document.querySelectorAll(".way").forEach((other) => other.classList.toggle("on", other === way));
    $("gate").replaceChildren(icon(`g-${layer}`, "gate-icon"));
    $("gate-name").textContent = way.querySelector("h3").textContent;
    $("trays").replaceChildren(...trays(resultsOf(layer)));
    if (first || still.matches) return;
    // Every envelope leaves the gate and lands in its tray.
    const from = $("gate").getBoundingClientRect();
    $("trays").querySelectorAll(".env").forEach((envelope, i) => {
      const to = envelope.getBoundingClientRect();
      const x = from.left + from.width / 2 - to.left - to.width / 2;
      const y = from.top + from.height / 2 - to.top - to.height / 2;
      envelope.animate(
        [{ transform: `translate(${x}px, ${y}px) scale(0.5)`, opacity: 0 }, { opacity: 1, offset: 0.35 }, { transform: "none", opacity: 1 }],
        { duration: 650, delay: i * 55, easing: "cubic-bezier(0.2, 0.7, 0.2, 1)", fill: "backwards" });
    });
  }

  // Rows of squares: data-marks says how many of each kind, data-rest what the others are.
  function drawCells(box) {
    const { total, marks, rest } = box.dataset;
    const counts = marks.split(" ").map((mark) => mark.split("=")).map(([kind, name]) => [kind, numbers[name]]);
    const left = numbers[total] - counts.reduce((sum, [, n]) => sum + n, 0);
    const kinds = rest === "held" ? [[rest, left], ...counts] : [...counts, [rest, left]];
    kinds.forEach(([kind, n]) => {
      for (let i = 0; i < n; i += 1) box.append(icon(`s-${kind}`, `sq ${kind}`));
    });
  }

  const ways = [...document.querySelectorAll(".way")];
  // On a small screen every step carries its own picture, and the scene is hidden.
  ways.forEach((way) => {
    way.prepend(icon(`g-${way.dataset.layer}`, "gate-icon own"));
    way.append(el("ul", "trays own", ...trays(resultsOf(way.dataset.layer))));
  });
  document.querySelectorAll(".cells").forEach(drawCells);
  show(ways[0]);
  $("scene").hidden = false;
  $("scrolly").classList.add("live");
  const watcher = new IntersectionObserver((seen) => {
    const now = seen.filter((entry) => entry.isIntersecting).pop();
    if (now) show(now.target);
  }, { rootMargin: "-45% 0px -45% 0px" });
  ways.forEach((way) => watcher.observe(way));

  // The 3D version. If anything about it fails, the plain story takes over.
  const root = document.documentElement;
  const version = new URL(document.currentScript.src).search;
  let stopFilm = null;
  function plain() {
    root.classList.remove("cinema");
    stopFilm?.();
    stopFilm = null;
    $("switch").hidden = !window.WebGL2RenderingContext;
  }
  async function cinema() {
    root.classList.add("cinema");
    window.scrollTo(0, 0);
    try {
      const { start } = await import(`./stage.js${version}`);
      stopFilm = await start($("film"), window.REPLAY);
    } catch (error) {
      console.warn("The 3D version did not start, so this is the plain one.", error);
      plain();
      $("switch").hidden = true;
    }
  }
  $("to-plain").addEventListener("click", () => { plain(); window.scrollTo(0, 0); });
  $("to-film").addEventListener("click", cinema);
  if (root.classList.contains("cinema")) cinema(); else plain();
})();
