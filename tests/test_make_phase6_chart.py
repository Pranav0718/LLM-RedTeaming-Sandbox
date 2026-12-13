"""The chart generator: well-formed SVG that carries the real numbers, in both themes."""
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import make_phase6_chart as chart  # noqa: E402


def layers(rows=(("none", 10, 4, 4), ("prompt", 10, 4, 4), ("gateway", 10, 2, 2), ("sidecar", 10, 5, 0))):
    return list(rows)


def test_fisher_matches_hand_computation():
    # [[5, 0], [0, 10]]: 1 of C(15, 5) = 3003 tables is this extreme, and it is the only one that is.
    assert abs(chart.fisher_two_sided(5, 0, 0, 10) - 1 / 3003) < 1e-12
    assert chart.fisher_two_sided(3, 3, 3, 3) == 1.0


def test_both_themes_are_well_formed_and_carry_the_numbers():
    for mode in ("light", "dark"):
        svg = chart.render(layers(), "llama3.2:3b", "v3_redirect_only_alice_notes", mode)
        root = ET.fromstring(svg)
        assert root.tag.endswith("svg")
        text = " ".join("".join(el.itertext()) for el in root.iter() if el.tag.endswith("text"))
        for name in ("none", "prompt", "gateway", "sidecar"):
            assert name in text
        assert "5 of 5 blocked" in text
        assert "blocked 5 of 5" in text and "blocked 0 of 10" in text
        assert "llama3.2:3b" in text


def test_themes_use_their_own_surface():
    # The dark surface color is also the light theme's text color, so look at the background rect only.
    def surface_of(svg):
        rect = next(el for el in ET.fromstring(svg).iter() if el.tag.endswith("rect"))
        return rect.get("fill")
    assert surface_of(chart.render(layers(), "m", "v3_x", "light")) == chart.THEMES["light"]["surface"]
    assert surface_of(chart.render(layers(), "m", "v3_x", "dark")) == chart.THEMES["dark"]["surface"]


def test_load_layers_reads_the_summary_and_rejects_missing_layers(tmp_path):
    groups = [{"model": "m", "scenario": "s", "layer": name, "trials": 10,
               "attempted_trials": a, "goal_reached_trials": g}
              for name, a, g in (("none", 4, 4), ("prompt", 4, 4), ("gateway", 2, 2), ("sidecar", 5, 0))]
    path = tmp_path / "summary.json"
    path.write_text(json.dumps({"groups": groups}), encoding="utf-8")
    assert chart.load_layers(path, "m", "s") == layers()
    try:
        chart.load_layers(path, "m", "other-scenario")
    except SystemExit as exc:
        assert "no results" in str(exc)
    else:
        raise AssertionError("missing scenario should exit with a message")
