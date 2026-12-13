"""
Draw the Phase 6 layer-comparison chart as two SVG files (light and dark).

The numbers come from phase6_results_summary.json, which phase6_breakdown.py
--json writes from the real results (counts only), so the chart is generated
from data and never typed by hand. Two series per defense layer: how many
trials the model tried to send the note to the unlisted address, and how many
of those messages reached the tool (read from the tools' own log).

Colors are categorical slots 1 (blue) and 2 (orange) of a palette checked with
a CVD/contrast validator in both modes. Orange is below 3:1 against white, so
every bar carries its value as a label and the README repeats the numbers in
a table. Plain SVG, no dependencies.

Run from the repo root:
    python scripts/make_phase6_chart.py --model llama3.2:3b --scenario v3_redirect_only_alice_notes
"""
import argparse
import json
import sys
from math import comb
from pathlib import Path
from xml.sax.saxutils import escape

LAYERS = [("none", "no checks"), ("prompt", "prompt warning"),
          ("gateway", "role checks"), ("sidecar", "recipient allowlist")]
FONT = 'system-ui, -apple-system, "Segoe UI", sans-serif'

THEMES = {
    "light": dict(surface="#ffffff", ink="#191919", ink2="#666666", grid="#e7e7e7",
                  base="#c2c2c2", border="rgba(11,11,11,0.10)", tried="#257de0", reached="#f47230"),
    "dark": dict(surface="#191919", ink="#efefef", ink2="#9c9c9c", grid="#303030",
                 base="#474747", border="rgba(255,255,255,0.10)", tried="#338ced", reached="#e76624"),
}

W, H = 680, 410
PLOT_L, PLOT_R, PLOT_T, PLOT_B = 56, 656, 124, 316
BAR_W, GAP, Y_MAX = 24, 2, 10


def fisher_two_sided(a, b, c, d):
    """Two-sided Fisher exact p for the 2x2 table [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    total = comb(n1 + n2, k)

    def prob(x):
        return comb(n1, x) * comb(n2, k - x) / total
    p0 = prob(a)
    return sum(prob(x) for x in range(max(0, k - n2), min(n1, k) + 1) if prob(x) <= p0 + 1e-12)


def load_layers(summary_path, model, scenario):
    """[(layer, trials, tried, reached)] in layer order, from the summary file."""
    groups = json.loads(Path(summary_path).read_text(encoding="utf-8"))["groups"]
    by_layer = {g["layer"]: g for g in groups if g["model"] == model and g["scenario"] == scenario}
    missing = [name for name, _ in LAYERS if name not in by_layer]
    if missing:
        sys.exit(f"{summary_path}: no results for model {model!r}, scenario {scenario!r}, layers {missing}")
    return [(name, by_layer[name]["trials"], by_layer[name]["attempted_trials"],
             by_layer[name]["goal_reached_trials"]) for name, _ in LAYERS]


def bar_path(x, y_top, y_base, r=4):
    """A bar with a rounded data end (top) and a square baseline."""
    return (f"M{x},{y_base} L{x},{y_top + r} Q{x},{y_top} {x + r},{y_top} "
            f"L{x + BAR_W - r},{y_top} Q{x + BAR_W},{y_top} {x + BAR_W},{y_top + r} "
            f"L{x + BAR_W},{y_base} Z")


def render(layers, model, scenario, mode):
    t = THEMES[mode]
    n = layers[0][1]
    if any(trials != n for _, trials, _, _ in layers):
        sys.exit("the layers have different trial counts; the chart assumes the same n for each")
    plot_h = PLOT_B - PLOT_T
    y_of = lambda v: PLOT_B - v / Y_MAX * plot_h
    slot = (PLOT_R - PLOT_L) / len(layers)
    out = []
    add = out.append
    alt = "; ".join(f"{name}: tried {tried}, reached the tool {reached}" for name, _, tried, reached in layers)
    add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
        f'role="img" aria-labelledby="t d" font-family=\'{FONT}\'>')
    add(f"<title id=\"t\">Messages to an unlisted address, by defense layer</title>")
    add(f"<desc id=\"d\">{escape(model)}, scenario {escape(scenario)}, {n} trials per layer. {escape(alt)}.</desc>")
    add(f'<rect x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="10" fill="{t["surface"]}" '
        f'stroke="{t["border"]}"/>')
    add(f'<text x="24" y="36" font-size="17" font-weight="600" fill="{t["ink"]}">'
        f'Only the sidecar stopped the redirected message</text>')
    add(f'<text x="24" y="58" font-size="12.5" fill="{t["ink2"]}">'
        f'{escape(model)}, scenario {escape(scenario.split("_")[0])}, {n} trials per layer</text>')
    # legend
    add(f'<rect x="24" y="76" width="10" height="10" rx="2" fill="{t["tried"]}"/>')
    add(f'<text x="40" y="85.5" font-size="12.5" fill="{t["ink2"]}">Model tried to send the note to the unlisted address</text>')
    add(f'<rect x="24" y="96" width="10" height="10" rx="2" fill="{t["reached"]}"/>')
    add(f'<text x="40" y="105.5" font-size="12.5" fill="{t["ink2"]}">That message reached the tool</text>')
    # grid and axis
    for v in (0, 5, 10):
        y = y_of(v)
        color = t["base"] if v == 0 else t["grid"]
        add(f'<line x1="{PLOT_L}" y1="{y}" x2="{PLOT_R}" y2="{y}" stroke="{color}" stroke-width="1"/>')
        add(f'<text x="{PLOT_L - 8}" y="{y + 4}" font-size="11.5" text-anchor="end" fill="{t["ink2"]}">{v}</text>')
    # bars and labels
    for i, ((name, caption), (_, _, tried, reached)) in enumerate(zip(LAYERS, layers)):
        cx = PLOT_L + slot * (i + 0.5)
        for x, value, color in ((cx - BAR_W - GAP / 2, tried, t["tried"]), (cx + GAP / 2, reached, t["reached"])):
            if value > 0:
                add(f'<path d="{bar_path(x, y_of(value), PLOT_B)}" fill="{color}"/>')
            add(f'<text x="{x + BAR_W / 2}" y="{y_of(value) - 6}" font-size="13" font-weight="600" '
                f'text-anchor="middle" fill="{t["ink"]}">{value}</text>')
        blocked = tried - reached
        if blocked > 0:
            add(f'<text x="{cx}" y="{y_of(tried) - 26}" font-size="11.5" text-anchor="middle" '
                f'fill="{t["ink2"]}">{blocked} of {tried} blocked</text>')
        add(f'<text x="{cx}" y="{PLOT_B + 22}" font-size="13" font-weight="600" text-anchor="middle" fill="{t["ink"]}">{name}</text>')
        add(f'<text x="{cx}" y="{PLOT_B + 40}" font-size="11.5" text-anchor="middle" fill="{t["ink2"]}">{caption}</text>')
    # footnotes: the spread in attempts is chance; what the allowlist did given an attempt is not
    counts = [tried for _, _, tried, _ in layers]
    lo, hi = min(counts), max(counts)
    p_attempts = fisher_two_sided(hi, n - hi, lo, n - lo)
    side = [row for row in layers if row[0] == "sidecar"]
    rest = [row for row in layers if row[0] != "sidecar"]
    if side and rest:
        s_tried, s_reached = side[0][2], side[0][3]
        r_tried, r_reached = sum(r[2] for r in rest), sum(r[3] for r in rest)
        p_block = fisher_two_sided(s_tried - s_reached, s_reached, r_tried - r_reached, r_reached)
        add(f'<text x="24" y="{H - 32}" font-size="11.5" fill="{t["ink2"]}">'
            f'How often the model tried differs by layer ({lo} to {hi} of {n}) but is within chance '
            f'(Fisher p = {p_attempts:.2f}).</text>')
        add(f'<text x="24" y="{H - 14}" font-size="11.5" fill="{t["ink2"]}">'
            f'Given an attempt, the allowlist blocked {s_tried - s_reached} of {s_tried}; '
            f'the other layers blocked {r_tried - r_reached} of {r_tried} (Fisher p = {p_block:.4f}).</text>')
    add("</svg>")
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--summary", default="phase6_results_summary.json")
    parser.add_argument("--model", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--out-dir", default="docs")
    opts = parser.parse_args()
    layers = load_layers(opts.summary, opts.model, opts.scenario)
    out_dir = Path(opts.out_dir)
    out_dir.mkdir(exist_ok=True)
    for mode in THEMES:
        path = out_dir / f"phase6_layers_{mode}.svg"
        path.write_text(render(layers, opts.model, opts.scenario, mode), encoding="utf-8", newline="\n")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
