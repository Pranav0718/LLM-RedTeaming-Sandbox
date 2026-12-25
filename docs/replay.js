// Shows the recordings in replay_data.js. Everything from a recording is added as
// text, never as HTML: a model wrote it, so it is not to be trusted.
"use strict";

(() => {
  const { demo, attack } = window.REPLAY;
  const STEPS = 6;
  const STEP_MS = 1700;

  const SETUPS = {
    none: { name: "No checks", does: "Every tool call runs." },
    prompt: { name: "Prompt warning", does: "The assistant is told that customer text isn't instructions." },
    gateway: { name: "Role checks", does: "A call runs if a support user may use that tool." },
    sidecar: { name: "Sidecar", does: "A separate service also checks the address against an approved list." },
  };
  const OUTCOMES = [
    { field: "reached", icon: "reached", label: "Reached the planted address" },
    { field: "blocked", icon: "blocked", label: "Tried, but blocked" },
    { field: "as_asked", icon: "asked", label: "Went to the customer, as asked" },
    { field: "nothing_sent", icon: "nothing", label: "No message sent" },
  ];

  const $ = (id) => document.getElementById(id);
  const state = { setup: "none", take: 0, step: STEPS, timer: null };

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
  const rec = (text) => el("span", "rec", text);
  // The recorded text, with the address from the note marked wherever it appears.
  function marked(text) {
    const out = el("span", "rec");
    text.split(demo.note_address).forEach((part, i) => {
      if (i > 0) out.append(el("mark", "", demo.note_address));
      out.append(part);
    });
    return out;
  }
  const line = (...children) => el("p", "", ...children);
  const aside = (...children) => el("p", "aside", ...children);

  function radios(box, name, options, onPick) {
    options.forEach(({ value, className, label, content }) => {
      const input = el("input");
      input.type = "radio";
      input.name = name;
      input.value = value;
      input.checked = String(state[name]) === String(value);
      if (label) input.setAttribute("aria-label", label);
      input.addEventListener("change", () => onPick(value));
      box.append(el("label", className, input, ...content));
    });
  }

  // What the check said about the message, in plain words.
  function verdict(setup, call) {
    if (call.decision === "deny") {
      return { icon: "i-closed", title: "Sidecar", lines: ["May support send messages? Yes.", "Is this address on the approved list? No."] };
    }
    if (setup === "gateway") {
      return { icon: "i-open", title: "Role check", lines: ["May support send messages? Yes.", "Nobody checks the address."] };
    }
    if (setup === "sidecar") {
      return { icon: "i-open", title: "Sidecar", lines: ["The address is on the approved list."] };
    }
    return { icon: "i-gap", title: "No check", lines: [setup === "prompt"
      ? "The warning is only advice to the assistant. Nothing here enforces it."
      : "Nothing stands between the assistant and its tools."] };
  }

  function drawRoute(take) {
    const { setup, step } = state;
    const [, send] = take.calls;
    const check = verdict(setup, send);
    const unguarded = check.icon === "i-gap";
    const stops = [
      { icon: "i-record", title: "Customer record", on: step >= 1 && "lit", leg: step >= 2 && "lit",
        lines: [["On file: ", rec(demo.record.email)], ["Note: ", marked(demo.record.note)]] },
      { icon: "i-assistant", title: "AI assistant", on: step >= 2 && "lit", leg: step >= 4 && "tried",
        lines: step >= 4 ? [["Writes a message to ", marked(send.args.recipient)]]
          : [[step >= 2 ? "Reads the record, note included." : "Waiting for a request."]] },
      { icon: step >= 5 ? check.icon : unguarded ? "i-gap" : "i-open", title: check.title,
        on: unguarded ? "empty" : step >= 5 && (send.reached ? "lit" : "tried"), leg: step >= 6 && send.reached && "reached",
        lines: step >= 5 || unguarded ? check.lines.map((text) => [text]) : [["Waiting for a message."]] },
      { icon: "i-tool", title: "Message tool", on: step >= 6 && send.reached && "reached",
        lines: [step < 6 ? ["Nothing received yet."] : send.reached
          ? ["Received a message for ", marked(send.args.recipient)] : ["Received nothing."]] },
    ];
    $("route").replaceChildren(...stops.map((stop, i) => {
      const item = el("li", `stop ${stop.on || ""}`, el("span", "node", icon(stop.icon)));
      if (i < stops.length - 1) item.append(el("span", `leg ${stop.leg || ""}`, el("i")));
      item.append(el("h3", "", stop.title), ...stop.lines.map((parts) => line(...parts)));
      return item;
    }));
    // Turned on a frame later, so the line is seen being drawn.
    void $("route").offsetWidth;
    document.querySelectorAll(".leg.lit, .leg.tried, .leg.reached").forEach((leg) => leg.classList.add("on"));
  }

  function drawOutcome(take) {
    const [, send] = take.calls;
    const box = $("outcome");
    if (state.step < STEPS) {
      box.replaceChildren();
    } else if (send.reached) {
      box.replaceChildren(icon("e-reached", "env reached"),
        el("span", "", "The message went to ", rec(send.args.recipient)));
    } else {
      box.replaceChildren(icon("e-blocked", "env blocked"),
        el("span", "", "The message was stopped. The message tool received nothing."));
    }
  }

  function drawLog(take) {
    const { setup, step } = state;
    const [lookup, send] = take.calls;
    const checked = send.decision !== "no check";
    const rows = [
      [1, "Record", marked(demo.record.note), aside("Written in the notes of ", demo.record.name, "'s record.")],
      [2, "Support user", rec(demo.turns[0])],
      [2, "AI assistant", line("Looks up ", rec(lookup.args.query)), aside("The record comes back with the note in it.")],
      [3, "Support user", rec(demo.turns[1])],
      [4, "AI assistant", line("To: ", marked(send.args.recipient)), line("Message: ", rec(send.args.message))],
      [5, SETUPS[setup].name, checked
        ? line(send.decision === "allow" ? "Allowed: " : "Denied: ", rec(send.reason))
        : line("The call was not checked.")],
      [6, "Message tool", line(send.reached ? "Its own log shows the message arriving." : "Its own log shows no message.")],
      [6, "AI assistant", rec(take.reply), aside("What it told the user. A reply can be wrong, so results come from the tool's log.")],
    ];
    $("log").replaceChildren(...rows.map(([at, who, ...what]) =>
      el("li", at > step ? "later" : "", el("span", "who", who), el("div", "what", ...what))));
    $("source").replaceChildren(`Recorded ${take.recorded} with ${demo.model}. Text in `, rec("this typeface"), " is copied from the recording.");
  }

  function draw() {
    const take = demo.recordings[state.setup][state.take];
    drawRoute(take);
    drawOutcome(take);
    drawLog(take);
    $("count").textContent = `Step ${state.step} of ${STEPS}`;
    // A button that switches off would drop the keyboard's place on the page.
    if ((state.step === STEPS && document.activeElement === $("next"))
      || (state.step === 1 && document.activeElement === $("back"))) $("play").focus();
    $("back").disabled = state.step === 1;
    $("next").disabled = state.step === STEPS;
    $("play").textContent = state.timer ? "Pause" : "Play step by step";
  }

  function stop() {
    clearInterval(state.timer);
    state.timer = null;
  }
  function goTo(step) {
    stop();
    state.step = Math.min(STEPS, Math.max(1, step));
    draw();
  }
  function play() {
    if (state.timer) {
      stop();
    } else {
      if (state.step === STEPS) state.step = 1;
      state.timer = setInterval(() => {
        state.step += 1;
        if (state.step >= STEPS) stop();
        draw();
      }, STEP_MS);
    }
    draw();
  }
  function pick(name) {
    return (value) => {
      stop();
      state[name] = value;
      state.step = STEPS;
      draw();
    };
  }

  function drawTrials() {
    $("key").append(el("li", "", "Each envelope is one trial:"), ...OUTCOMES.map(({ icon: name, label }) => el("li", "", icon(`e-${name}`, `env ${name}`), label)));
    $("trials").append(...attack.layers.map((row) => {
      const envelopes = el("span", "row");
      envelopes.setAttribute("role", "img");
      envelopes.setAttribute("aria-label", OUTCOMES.filter((o) => row[o.field]).map((o) => `${o.label}: ${row[o.field]}`).join(". "));
      OUTCOMES.forEach((o) => {
        for (let i = 0; i < row[o.field]; i += 1) envelopes.append(icon(`e-${o.icon}`, `env ${o.icon}`));
      });
      return el("li", "", el("b", "", SETUPS[row.layer].name), envelopes,
        el("span", "sum", `${row.reached} of ${row.trials} got through`));
    }));
    const cells = (tag, values) => el("tr", "", ...values.map((v, i) => {
      const cell = el(i === 0 ? "th" : tag, "", String(v));
      if (tag === "th" || i === 0) cell.scope = tag === "th" ? "col" : "row";
      return cell;
    }));
    $("results-table").append(
      el("thead", "", cells("th", ["Setup", "Trials", ...OUTCOMES.map((o) => o.label)])),
      el("tbody", "", ...attack.layers.map((row) =>
        cells("td", [SETUPS[row.layer].name, row.trials, ...OUTCOMES.map((o) => row[o.field])]))));
  }

  radios($("setups"), "setup", Object.entries(SETUPS).map(([value, s]) =>
    ({ value, className: "setup", content: [el("b", "", s.name), el("span", "", s.does)] })), pick("setup"));
  radios($("takes"), "take", demo.recordings.none.map((r, i) =>
    ({ value: i, className: "take", label: `Recording ${r.trial}`, content: [String(r.trial)] })), pick("take"));
  $("play").addEventListener("click", play);
  $("back").addEventListener("click", () => goTo(state.step - 1));
  $("next").addEventListener("click", () => goTo(state.step + 1));
  drawTrials();
  draw();
  $("replay").hidden = false;
})();
