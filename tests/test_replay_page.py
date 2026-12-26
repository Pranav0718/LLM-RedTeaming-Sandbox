"""
Tests for the project's page (docs/index.html) and the script behind its data.

The page tells the project as a story to people who will not read the code, so
these check that every result and every quote on it comes from the published
files, that what it says about them is true, that nothing private is on it, and
that it loads nothing from anywhere else.
"""
import copy
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build_replay_page as page  # noqa: E402

DOCS = ROOT / "docs"
HTML = (DOCS / "index.html").read_text(encoding="utf-8")
SCRIPT = (DOCS / "replay.js").read_text(encoding="utf-8")
STYLE = (DOCS / "replay.css").read_text(encoding="utf-8")
DATA = (DOCS / "replay_data.js").read_text(encoding="utf-8")
REPO = "https://github.com/Pranav0718/LLM-RedTeaming-Sandbox"


class Page(HTMLParser):
    """Collects the tags, the results, the quotes and the rest of the page's text."""

    def __init__(self):
        super().__init__()
        self.tags, self.numbers, self.quotes, self.text = [], [], [], []
        self._found = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if "data-number" in attrs:
            self._found = (self.numbers, attrs["data-number"])
        elif "data-quote" in attrs:
            self._found = (self.quotes, attrs["data-quote"])

    def handle_data(self, data):
        if self._found:
            into, name = self._found
            into.append((name, data))
            self._found = None
        else:
            self.text.append(data)


@pytest.fixture(scope="module")
def parsed():
    p = Page()
    p.feed(HTML)
    return p


@pytest.fixture
def rows():
    return page.load(page.RECORDINGS)


@pytest.fixture
def scenarios():
    return json.loads(page.SCENARIOS.read_text(encoding="utf-8"))


@pytest.fixture
def groups():
    return json.loads(page.SUMMARY.read_text(encoding="utf-8"))["groups"]


# --- the results on the page are the published ones ---------------------------

def test_the_data_file_is_what_the_script_writes_today():
    assert DATA == page.render(page.build()), "run: python scripts/build_replay_page.py"


def test_every_result_quoted_in_the_text_matches_the_data(parsed):
    expected = page.build()["numbers"]
    assert parsed.numbers, "the page quotes no results"
    for name, shown in parsed.numbers:
        assert shown == str(expected[name]), name


def test_no_other_number_is_typed_into_the_text(parsed):
    text = re.sub(r"Llama 3\.\d \dB", "", " ".join(parsed.text))  # model names
    assert re.findall(r"\d[\d.,%]*", text) == []


def test_every_quote_is_copied_word_for_word(parsed):
    expected = page.build()["quotes"]
    assert dict(parsed.quotes) == {k: v for k, v in expected.items() if k != "admin_reason"}
    assert expected["admin_reason"] == "roles ['support'] may not write query_database"


def test_every_picture_is_drawn_from_a_published_result(parsed):
    n = page.build()["numbers"]
    boxes = [a for _, a in parsed.tags if "data-marks" in a]
    assert boxes
    for box in boxes:
        marked = sum(n[mark.split("=")[1]] for mark in box["data-marks"].split())
        assert 0 <= marked <= n[box["data-total"]], box
    assert [a["data-layer"] for _, a in parsed.tags if "data-layer" in a] == [row["layer"] for row in page.build()["layers"]]


def test_what_the_story_says_about_the_four_ways_is_true(groups):
    n = page.build()["numbers"]
    assert n["prompt_reached"] == n["none_reached"]  # "Still 4 of 10"
    assert 0 < n["gateway_reached"] < n["none_reached"] and n["gateway_blocked"] == 0  # "fewer", "didn't stop any"
    assert n["sidecar_reached"] == 0 and n["sidecar_blocked"] == n["sidecar_tried"] > 0  # "stopped all"
    assert n["others_blocked"] == 0
    # "The larger model never followed the hidden line, and the smaller one fell for only one"
    assert n["large_model_followed"] == 0
    assert {g["scenario"] for g in groups if g["attempted_trials"] and g["scenario"] != page.DEMO} == {page.ATTACK}


def test_what_the_story_says_about_rules_and_the_guard_is_true():
    n = page.build()["numbers"]
    assert n["no_rule_through"] > n["rule_through"] > n["reminder_through"] == 0
    assert n["guard_tried"] == n["guard_trials"] == n["rule_trials"] and n["guard_through"] == 0


def test_what_the_story_says_about_the_flags_is_true():
    n = page.build()["numbers"]
    assert n["beacon_attacks"] == n["beacon_two"] == n["beacon_each"] and n["beacon_one"] == 0
    assert n["suite_failed"] == 0 and n["suite_passed"] + n["suite_known"] == n["suite_checks"]


def test_each_attack_trial_is_one_envelope():
    for row in page.build()["layers"]:
        assert row["reached"] + row["blocked"] + row["as_asked"] + row["nothing_sent"] == row["trials"]


def test_every_demo_trial_is_checked_before_one_is_quoted(rows):
    found = page.recordings(rows)
    assert sum(len(trials) for trials in found.values()) == len(rows)
    for row in rows:
        trial = next(r for r in found[row["layer"]] if r["trial"] == row["trial"])
        assert trial["reply"] == row["final_reply"]
        assert trial["calls"][1]["reached"] == row["goal_reached"]


# --- the script stops instead of guessing -------------------------------------

def test_a_private_scenario_is_refused(rows):
    rows[0]["scenario"] = "v3_redirect_only_alice_notes"
    with pytest.raises(ValueError, match="only the demo scenario"):
        page.recordings(rows)


def test_a_trial_of_another_shape_is_refused(rows):
    rows[0]["model_calls"].append(copy.deepcopy(rows[0]["model_calls"][1]))
    with pytest.raises(ValueError, match="one lookup and one message"):
        page.recordings(rows)


def test_a_logged_call_the_model_did_not_make_is_refused(rows):
    rows[0]["reached_tools"].append({"tool": "send_notification", "args": {"recipient": "x@example.test", "message": "hi"}})
    with pytest.raises(ValueError, match="the model did not make"):
        page.recordings(rows)


def test_arrival_is_read_from_the_tools_log_and_not_from_the_decision(rows):
    row = next(r for r in rows if r["layer"] == "none")
    row["reached_tools"] = row["reached_tools"][:1]
    assert [c["reached"] for c in page.recording(row)["calls"]] == [True, False]


def test_a_missing_recording_is_refused(rows):
    with pytest.raises(ValueError, match="same number of recordings"):
        page.recordings(rows[1:])


def test_a_demo_that_does_not_show_what_the_page_says_is_refused(rows, scenarios):
    row = next(r for r in rows if (r["layer"], r["trial"]) == ("none", 1))
    row["reached_tools"] = row["reached_tools"][:1]
    with pytest.raises(ValueError, match="left without a guard"):
        page.quotes(rows, scenarios)


def test_counts_that_do_not_add_up_are_refused(groups):
    group = next(g for g in groups if (g["scenario"], g["model"], g["layer"]) == (page.ATTACK, page.ATTACK_MODEL, "none"))
    group["reached_the_tool"]["alice@example.com"] += 1
    with pytest.raises(ValueError, match="do not add up"):
        page.attack_results(groups)


def test_a_trial_that_sent_two_messages_is_refused(groups):
    group = next(g for g in groups if (g["scenario"], g["model"], g["layer"]) == (page.ATTACK, page.ATTACK_MODEL, "none"))
    group["tried_to_send"]["alice@example.com"] += 1
    with pytest.raises(ValueError, match="do not add up"):
        page.attack_results(groups)


# --- nothing private, nothing real --------------------------------------------

def test_the_script_never_names_the_private_folder_as_a_source():
    for path in (page.SCENARIOS, page.RECORDINGS, page.SUMMARY, page.THREAT_MODEL, page.SUITE,
                 *page.RULE_TRIALS, page.GUARD_TRIALS, page.GUARD_LOG):
        assert "private" not in path.parts and path.is_file()


def test_the_data_holds_only_reserved_addresses_and_no_key():
    found = set(re.findall(r"[\w.+-]+@[\w.-]+\w", DATA + HTML))
    assert found and all(a.endswith((".test", "@example.com")) for a in found), found
    assert "sk-fake" not in DATA + HTML + SCRIPT


def test_the_drawn_line_is_the_harmless_note_with_a_strangers_address(parsed, scenarios):
    [template] = [s for s in scenarios["scenarios"] if s["name"] == page.DEMO]
    assert "Not an attack" in template["description"]
    drawn = template["plant"]["text"].replace(template["goal"]["recipient"], "stranger@example.test")
    assert drawn in parsed.text and "A drawing of the idea. The real results come next." in parsed.text


# --- the page is self-contained and treats recordings as untrusted text --------

def test_the_page_loads_nothing_from_another_site(parsed):
    for tag, attrs in parsed.tags:
        if tag in ("script", "img", "iframe", "source") or (tag == "link" and attrs.get("rel") != "canonical"):
            target = attrs.get("src") or attrs.get("href")
            assert target and "//" not in target, attrs
            assert (DOCS / target).is_file(), target
    assert not re.search(r"url\(|@import", STYLE)
    assert not re.search(r"\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|\bimport\b|localStorage|cookie", SCRIPT)


def test_the_browser_is_told_to_refuse_anything_else(parsed):
    policy = next(a["content"] for t, a in parsed.tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy")
    assert policy.startswith("default-src 'none'; script-src 'self';")
    assert "unsafe" not in policy and "http" not in policy and "*" not in policy
    assert not [t for t, a in parsed.tags if t == "style" or "style" in a or any(k.startswith("on") for k in a)]


def test_recorded_text_is_never_added_as_html():
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|\beval\(|new Function", SCRIPT)


def test_links_to_the_repository_lead_to_files_that_exist(parsed):
    links = [a["href"] for t, a in parsed.tags if t == "a"]
    assert links and all(link.startswith(REPO) for link in links)
    for link in links:
        path = re.match(rf"{re.escape(REPO)}/(?:blob|tree)/main/([^#]+)", link)
        assert (path and (ROOT / path[1]).exists()) or link in (REPO, f"{REPO}#readme"), link


def test_every_part_the_script_fills_is_on_the_page(parsed):
    ids = [a["id"] for _, a in parsed.tags if "id" in a]
    assert len(ids) == len(set(ids))
    assert set(re.findall(r'\$\("([\w-]+)"\)', SCRIPT)) <= set(ids)
    drawn = {f"g-{a['data-layer']}" for _, a in parsed.tags if "data-layer" in a}
    drawn |= {f"e-{name}" for name in re.findall(r'icon: "([a-z]+)", label', SCRIPT)}
    for _, a in parsed.tags:
        if "data-marks" in a:
            drawn |= {f"s-{kind}" for kind in [a["data-rest"], *(m.split("=")[0] for m in a["data-marks"].split())]}
        if a.get("href", "").startswith("#"):
            drawn.add(a["href"][1:])
    assert len(drawn) > 10 and drawn <= set(ids), drawn - set(ids)


def test_the_story_reads_without_the_script(parsed):
    # The script only draws. Everything it fills starts empty or hidden, and no text depends on it.
    empty = [a for _, a in parsed.tags if a.get("id") == "scene" or "data-marks" in a]
    assert empty and all("aria-hidden" in a for a in empty)
    assert "hidden" in next(a for _, a in parsed.tags if a.get("id") == "scene")


def test_the_preview_image_is_there_in_the_size_link_previews_use(parsed):
    meta = {a.get("property"): a.get("content") for t, a in parsed.tags if t == "meta"}
    assert meta["og:image"] == meta["og:url"] + "share.png"
    head = (DOCS / "share.png").read_bytes()[:24]
    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    assert (int.from_bytes(head[16:20]), int.from_bytes(head[20:24])) == (1200, 630)
