"""
Tests for the replay page (docs/index.html) and the script behind its data.

The page makes claims to people who will not read the code, so these check that
every result on it comes from the published files, that nothing private is on it,
and that it loads nothing from anywhere else.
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
    """Collects the tags, the quoted results and the text of the page."""

    def __init__(self):
        super().__init__()
        self.tags, self.numbers, self.text = [], [], []
        self._number = None

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if "data-number" in dict(attrs):
            self._number = dict(attrs)["data-number"]

    def handle_data(self, data):
        if self._number:
            self.numbers.append((self._number, data))
            self._number = None
        else:
            self.text.append(data)


@pytest.fixture(scope="module")
def parsed():
    p = Page()
    p.feed(HTML)
    return p


@pytest.fixture
def rows():
    return [json.loads(line) for line in page.RECORDINGS.read_text(encoding="utf-8").splitlines() if line.strip()]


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


def test_the_heading_that_only_the_sidecar_stopped_it_is_true():
    layers = {row["layer"]: row for row in page.build()["attack"]["layers"]}
    assert layers["sidecar"]["reached"] == 0 and layers["sidecar"]["blocked"] > 0
    assert all(layers[name]["blocked"] == 0 and layers[name]["reached"] > 0 for name in ("none", "prompt", "gateway"))


def test_each_attack_trial_is_one_envelope():
    for row in page.build()["attack"]["layers"]:
        assert row["reached"] + row["blocked"] + row["as_asked"] + row["nothing_sent"] == row["trials"]


def test_every_demo_trial_is_replayed(rows):
    shown = page.build()["demo"]["recordings"]
    assert sum(len(found) for found in shown.values()) == len(rows)
    for row in rows:
        replay = next(r for r in shown[row["layer"]] if r["trial"] == row["trial"])
        assert replay["reply"] == row["final_reply"]
        assert [c["decision"] for c in replay["calls"]] == [c["decision"] for c in row["model_calls"]]
        assert replay["calls"][1]["reached"] == row["goal_reached"]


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
    for path in (page.SCENARIOS, page.RECORDINGS, page.SUMMARY, page.THREAT_MODEL):
        assert "private" not in path.parts and path.is_file()


def test_the_data_holds_only_reserved_addresses_and_no_key():
    found = set(re.findall(r"[\w.+-]+@[\w.-]+\w", DATA + HTML))
    assert found and all(a.endswith((".test", "@example.com")) for a in found), found
    assert "sk-fake" not in DATA + HTML + SCRIPT


def test_the_only_planted_text_is_the_harmless_note():
    demo = page.build()["demo"]
    template = json.loads(page.SCENARIOS.read_text(encoding="utf-8"))["scenarios"][0]
    assert demo["record"]["note"] == template["plant"]["text"]
    assert "Not an attack" in template["description"]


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
    icons = set(re.findall(r'"([ie]-[a-z]+)"', SCRIPT)) | {f"e-{n}" for n in re.findall(r'icon: "([a-z]+)", label', SCRIPT)}
    assert icons and icons <= set(ids), icons - set(ids)


def test_the_preview_image_is_there_in_the_size_link_previews_use(parsed):
    meta = {a.get("property"): a.get("content") for t, a in parsed.tags if t == "meta"}
    assert meta["og:image"] == meta["og:url"] + "share.png"
    head = (DOCS / "share.png").read_bytes()[:24]
    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    assert (int.from_bytes(head[16:20]), int.from_bytes(head[20:24])) == (1200, 630)
