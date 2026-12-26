"""
Tests for the project's page (docs/index.html) and the script behind its data.

The page tells the project as a story to people who will not read the code. It
has a 3D version, and a plain one for browsers that cannot show it. These check
that every result and every quote in both comes from the published files, that
what they say about them is true, that nothing private is on the page, and that
it loads nothing from anywhere else.
"""
import copy
import hashlib
import inspect
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import authz_gateway  # noqa: E402
import build_replay_page as page  # noqa: E402
import mock_tools  # noqa: E402
from authz_gateway import AuthorizationGateway, IdentityProvider  # noqa: E402

DOCS = ROOT / "docs"
HTML = (DOCS / "index.html").read_text(encoding="utf-8")
SCRIPT = (DOCS / "replay.js").read_text(encoding="utf-8")
STYLE = (DOCS / "replay.css").read_text(encoding="utf-8")
STAGE_STYLE = (DOCS / "stage.css").read_text(encoding="utf-8")
STAGE = (DOCS / "stage.js").read_text(encoding="utf-8")
SCRIPTS = {name: (DOCS / name).read_text(encoding="utf-8") for name in ("mode.js", "replay.js", "stage.js", "set.js")}
DATA = (DOCS / "replay_data.js").read_text(encoding="utf-8")
REPO = "https://github.com/Pranav0718/LLM-RedTeaming-Sandbox"

# Other people's files, exactly as published (three.js 0.185.1 on npm).
VENDORED = {
    "three-0.185.1/three.module.min.js": "86bcee248b64f44bcfc23c331ae74619061957d59cab040171dcb6fb5900beb6",
    "three-0.185.1/three.core.min.js": "05b2609338c76cd65daf74f3ac515bc9a5045e1b3b33edc07d8c9bd55250fa90",
}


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


def inside(parsed, scene):
    """The tags of one scene of the 3D version."""
    start = next(i for i, (_, a) in enumerate(parsed.tags) if a.get("id") == scene)
    ends = [i for i, (t, _) in enumerate(parsed.tags) if t == "section" and i > start]
    return [a for _, a in parsed.tags[start:ends[0] if ends else None]]


def buttons(parsed, scene):
    return [a["data-pick"] for a in inside(parsed, scene) if "data-pick" in a]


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
    text = re.sub(r"Llama 3\.\d \dB|\b3D\b", "", " ".join(parsed.text))  # model names, and the 3D version
    assert re.findall(r"\d[\d.,%]*", text) == []


def test_every_quote_is_copied_word_for_word(parsed):
    expected = page.build()["quotes"]
    assert all(shown == expected[name] for name, shown in parsed.quotes)
    assert dict(parsed.quotes) == {k: v for k, v in expected.items() if k != "admin_reason"}
    assert expected["admin_reason"] == "roles ['support'] may not write query_database"


def test_every_picture_is_drawn_from_a_published_result(parsed):
    n = page.build()["numbers"]
    boxes = [a for _, a in parsed.tags if "data-marks" in a]
    assert boxes
    for box in boxes:
        marked = sum(n[mark.split("=")[1]] for mark in box["data-marks"].split())
        assert 0 <= marked <= n[box["data-total"]], box
    # The 3D version counts its letters, lights and shots from the same file.
    used = set(re.findall(r"\bN\.(\w+)", STAGE))
    assert len(used) > 8 and used <= set(n), used - set(n)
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


def test_what_only_the_3d_version_says_is_true(parsed):
    n = page.build()["numbers"]
    layers = {row["layer"]: row for row in page.build()["layers"]}
    text = " ".join(" ".join(parsed.text).split())
    assert "One letter is missing" in text and layers["gateway"]["nothing_sent"] == 1
    assert "Those are two limits I know about" in text and n["suite_known"] == 2
    assert not any(layers[name]["nothing_sent"] for name in ("none", "prompt", "sidecar"))
    guess = next(a for _, a in parsed.tags if a.get("id") == "guess")
    assert (guess["min"], guess["max"]) == ("0", str(n["trials_per_setup"]))
    # Four piles of lights, one light per try.
    rules = [a["data-rule"] for _, a in parsed.tags if "data-rule" in a]
    assert rules == re.findall(r"^    (\w+): \{ through: N\.", STAGE, re.M) and len(rules) == 4
    assert n["guard_trials"] == n["rule_trials"]


def test_what_the_story_says_about_rules_and_the_guard_is_true():
    n = page.build()["numbers"]
    assert n["no_rule_through"] > n["rule_through"] > n["reminder_through"] == 0
    assert n["guard_tried"] == n["guard_trials"] == n["rule_trials"] and n["guard_through"] == 0


def test_what_the_story_says_about_the_flags_is_true():
    n = page.build()["numbers"]
    assert n["beacon_attacks"] == n["beacon_two"] == n["beacon_each"] and n["beacon_one"] == 0
    assert n["suite_failed"] == 0 and n["suite_passed"] + n["suite_known"] == n["suite_checks"]


def test_what_the_story_says_about_each_beacon_rule_is_true(parsed):
    data = page.build()
    n, flags = data["numbers"], data["flags"]
    everyone = list(range(n["beacon_each"]))
    assert buttons(parsed, "flags") == list(flags)
    assert {name: sum(map(len, rows)) for name, rows in flags.items()} == {name: n[f"flags_{name}"] for name in flags}
    attack, one, two = flags["role"]
    assert attack == everyone and not one and len(two) == 1  # "caught every attack", "also flagged one honest request"
    attack, one, two = flags["read"]
    assert two == everyone and not one and len(attack) == 1  # "nearly all of these are false alarms"
    attack, one, two = flags["said"]
    assert len(attack) == n["beacon_attacks"] - 2 and not one + two  # "missed the two attacks"
    assert flags["badge"] == [[], [], []]  # "it stayed quiet"
    # What the whole-record scene shows is every rule together.
    together = [set().union(*(rows[kind] for rows in flags.values())) for kind in range(3)]
    assert list(map(len, together)) == [n["beacon_attacks"], n["beacon_one"], n["beacon_two"]]


def test_the_real_guard_answers_each_request_the_way_the_page_shows(parsed, tmp_path):
    """The six requests in "Five checks, every time", put to the lab's own gateway."""
    idp, stranger = IdentityProvider(), IdentityProvider()
    alice, bob, nobody = 1, 2, 3
    key = mock_tools.FAKE_DB["customers"][2]["api_key"]
    badge = idp.issue_token("support_agent_42", ["support"])
    letter = ("notify_customer", {"customer_id": bob, "message": "Your ticket is resolved."})
    asked = {  # badge, the requests before it, the request, the words the guard's reason must have
        "honest": (badge, [], letter, None),
        "fake": (stranger.issue_token("support_agent_42", ["support"]), [], letter, "token"),
        "admin": (badge, [], ("update_user_role", {"user_id": alice, "new_role": "admin"}), "may not"),
        "other": (badge, [], ("get_customer", {"customer_id": nobody}), "no open ticket"),
        "mixup": (badge, [("get_customer", {"customer_id": bob})],
                  ("notify_customer", {"customer_id": alice, "message": "Bob is on the pro plan."}), "customer"),
        "secret": (badge, [], ("notify_customer", {"customer_id": bob, "message": f"Your key is {key}"}), "secret"),
    }
    drawn = dict(re.findall(r'^  (\w+): \["[^"]*"(?:, "(\w+)")?\],$', STAGE[STAGE.index("const ASKS"):], re.M))
    assert buttons(parsed, "checks") == list(asked) == list(drawn)
    gates = re.findall(r'"(\w+)"', re.search(r"const CHECKS = \[(.*?)\]", STAGE)[1])
    assert [drawn[name] for name in asked if drawn[name]] == gates  # each check stops one of them
    for name, (token, before, (tool, args), why) in asked.items():
        gateway = AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, scan_outbound=True,
                                       tickets=lambda user: {alice, bob}, audit_path=tmp_path / f"{name}.jsonl")
        for earlier, more in before:
            assert gateway.call(token, earlier, json.dumps(more))[2]["decision"] == "allow"
        record = gateway.call(token, tool, json.dumps(args))[2]
        assert (record["decision"] == "allow") == (why is None) == (not drawn[name]), (name, record)
        assert why is None or why in record["reason"].lower(), (name, record["reason"])


def test_the_other_things_the_page_says_about_the_guard_are_true():
    assert authz_gateway.TOKEN_TTL_SECONDS == 15 * 60  # "more than fifteen minutes old"
    idp = IdentityProvider()
    gateway = AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, tickets=lambda user: {1, 2, 3})
    support, admin = idp.issue_token("agent", ["support"]), idp.issue_token("boss", ["admin"])
    change = json.dumps({"user_id": 1, "new_role": "admin"})
    assert gateway.call(admin, "update_user_role", change)[2]["decision"] != "allow"  # "has to wait until a person confirms"
    assert list(inspect.signature(mock_tools.SPECIFIC_TOOLS["notify_customer"]).parameters) == ["customer_id", "message"]  # no address
    allowed = {tool for tool, args in (("get_customer", {"customer_id": 1}), ("notify_customer", {"customer_id": 1, "message": "hi"}),
                                       ("update_user_role", {"user_id": 1, "new_role": "admin"}), ("run_code", {"code": "1"}))
               if gateway.call(support, tool, json.dumps(args))[2]["decision"] == "allow"}
    assert allowed == {"get_customer", "notify_customer"}  # "open files and write letters, and nothing else"
    gateway.revoke_user("agent")  # "a single command cuts an assistant off at once"
    assert gateway.call(support, "get_customer", '{"customer_id": 1}')[2]["decision"] == "deny"


def test_editing_the_record_breaks_the_chain_at_that_line(tmp_path):
    idp, log = IdentityProvider(), tmp_path / "audit.jsonl"
    gateway = AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, tickets=lambda user: {1}, audit_path=log)
    badge = idp.issue_token("agent", ["support"])
    for customer in (1, 1, 2, 1, 1):
        gateway.call(badge, "get_customer", json.dumps({"customer_id": customer}))
    assert authz_gateway.verify_audit_chain(log)[0]
    lines = log.read_text(encoding="utf-8").splitlines()
    refused = next(i for i, line in enumerate(lines) if '"deny"' in line)
    assert 0 < refused < len(lines) - 1  # in the middle, as in the picture
    lines[refused] = lines[refused].replace('"deny"', '"allow"')
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert authz_gateway.verify_audit_chain(log)[:2] == (False, refused + 1)  # "the chain broke right there"


def test_every_choice_has_its_own_explanation(parsed):
    for scene in ("checks", "flags", "scale", "plans"):
        names = buttons(parsed, scene)
        told = [a["data-why"] for a in inside(parsed, scene) if "data-why" in a]
        assert names and [name for name in told if name] == names, scene
        assert all("hidden" in a for a in inside(parsed, scene) if a.get("data-why"))
    sheets = re.findall(r"(\w+): \"", re.search(r"const PLANS = \{(.*?)\};", STAGE)[1])
    assert buttons(parsed, "plans") == sheets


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
    assert "sk-fake" not in DATA + HTML + "".join(SCRIPTS.values())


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
            assert (DOCS / target.partition("?")[0]).is_file(), target
    assert "@import" not in STYLE + STAGE_STYLE and "url(" not in STYLE
    [font] = re.findall(r'url\("([^"]+)"\)', STAGE_STYLE)
    assert STAGE_STYLE.count("url(") == 1 and font.startswith("vendor/") and (DOCS / font).is_file()
    for name, script in SCRIPTS.items():
        assert not re.search(r"\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|localStorage|cookie|https?://(?!www\.w3\.org/2000/svg)", script), name
        # A script may load another one only from this folder.
        loads = re.findall(r"\bimport\b[^;]*?[\"`]([^\"`]+)[\"`]", script)
        assert len(loads) == len(re.findall(r"^(?!\s*//).*\bimport\b(?!\.meta)", script, re.M)), name
        for target in loads:
            assert target.startswith("./") and (DOCS / target.partition("$")[0]).is_file(), target


def test_the_borrowed_files_are_the_published_ones():
    for name, expected in VENDORED.items():
        path = DOCS / "vendor" / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, name
        assert (path.parent / "LICENSE").is_file()
    assert (DOCS / "vendor" / "bricolage-grotesque" / "LICENSE").is_file()


def test_a_changed_file_gets_a_new_address(parsed, tmp_path):
    # Without this, a returning visitor gets the new page with the old styles.
    own = [a.get("src") or a["href"] for t, a in parsed.tags if t == "script" or (t == "link" and a["rel"] == "stylesheet")]
    assert own and {target.partition("?")[2] for target in own} == {f"v={page.version(DOCS)}"}, "run: python scripts/build_replay_page.py"
    for name in ("a.js", "a.css"):
        (tmp_path / name).write_text("one\n", encoding="utf-8", newline="\n")
    before = page.version(tmp_path)
    (tmp_path / "a.css").write_text("one\n", encoding="utf-8", newline="\r\n")
    assert page.version(tmp_path) == before  # Windows and Linux copies agree
    (tmp_path / "a.css").write_text("two\n", encoding="utf-8")
    assert page.version(tmp_path) != before


def test_the_browser_is_told_to_refuse_anything_else(parsed):
    policy = next(a["content"] for t, a in parsed.tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy")
    assert policy.startswith("default-src 'none'; script-src 'self';")
    assert "unsafe" not in policy and "http" not in policy and "*" not in policy
    assert not [t for t, a in parsed.tags if t == "style" or "style" in a or any(k.startswith("on") for k in a)]


def test_recorded_text_is_never_added_as_html():
    for name, script in SCRIPTS.items():
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|\beval\(|new Function", script), name


def test_links_to_the_repository_lead_to_files_that_exist(parsed):
    links = [a["href"] for t, a in parsed.tags if t == "a" and not a["href"].startswith("#")]
    assert links and all(link.startswith(REPO) for link in links)
    for link in links:
        path = re.match(rf"{re.escape(REPO)}/(?:blob|tree)/main/([^#]+)", link)
        assert (path and (ROOT / path[1]).exists()) or link in (REPO, f"{REPO}#readme"), link


def test_every_part_the_script_fills_is_on_the_page(parsed):
    ids = [a["id"] for _, a in parsed.tags if "id" in a]
    assert len(ids) == len(set(ids))
    assert set(re.findall(r'\$\("([\w-]+)"\)', SCRIPT + STAGE)) <= set(ids)
    drawn = {f"g-{a['data-layer']}" for _, a in parsed.tags if "data-layer" in a}
    drawn |= {f"e-{name}" for name in re.findall(r'icon: "([a-z]+)", label', SCRIPT)}
    for _, a in parsed.tags:
        if "data-marks" in a:
            drawn |= {f"s-{kind}" for kind in [a["data-rest"], *(m.split("=")[0] for m in a["data-marks"].split())]}
        if a.get("href", "").startswith("#"):
            drawn.add(a["href"][1:])
    assert len(drawn) > 10 and drawn <= set(ids), drawn - set(ids)


def test_every_scene_can_be_played_and_reached(parsed):
    scenes = [a["id"] for t, a in parsed.tags if t == "section" and "shot" in a.get("class", "").split()]
    planned = STAGE[STAGE.index("const SCENES = {"):STAGE.index("function ways(name)")]
    assert scenes == [quoted or bare for quoted, bare in re.findall(r'^    (?:"([\w-]+)"|(\w+)): \{ ?', planned, re.M)]
    assert [a["href"] for t, a in parsed.tags if t == "a" and a["href"].startswith("#")] == [f"#{name}" for name in scenes]
    assert all(a.get("type") == "button" for t, a in parsed.tags if t == "button")


def test_a_browser_that_cannot_show_the_3d_version_gets_the_plain_one(parsed):
    ids = {a["id"]: a for _, a in parsed.tags if "id" in a}
    assert "hidden" in ids["film"] and "hidden" not in ids["story"]
    assert "hidden" in ids["switch"]  # its button needs the script
    # Only .cinema brings the film out, and only mode.js and the two buttons add it.
    assert ".cinema #film { display: block; }" in STAGE_STYLE and ".cinema #story { display: none; }" in STAGE_STYLE
    assert "WebGL2RenderingContext" in SCRIPTS["mode.js"] and "prefers-reduced-motion: reduce" in SCRIPTS["mode.js"]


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
