"""WO-235 — a position that a cut falls inside is not left in the digest.

The redactor recognises a position by its whole shape. The analysis keeps only part of
some lines and records, and it used to hand the digest the part: a cap that fell inside
a position left half of it, which no rule matched, and the half went into `digest.md`
as it stood. Now the digest redacts the whole text and cuts afterwards.

Layers:
1. Each of the places the analysis cuts, through the pipeline `analyze_files` runs: a
   capture built so that the cap falls at every point inside a made-up position, in
   every notation the redactor knows.
2. `digest.json`, which is local and not redacted, is what it was.
3. A capture that itself ends inside a position: there is nothing whole to redact
   first, so the redactor knows the SDK's own shapes cut short at the end of a text.
4. What that rule must leave alone.

Every coordinate here is made up.
"""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

import loganalyzer.analyze as analyze_module
from loganalyzer.analyze import (GAP_EVIDENCE_CHARS, LAST_AUTH_CHARS, TAIL_RECORD_CHARS,
                                 UNKNOWN_SAMPLE_CHARS, Gap)
from loganalyzer.classify import Matcher, Vocabulary
from loganalyzer.cli import VOCAB_DIR, _pipeline, main
from loganalyzer.emit.digest import Redactor, render_json, render_markdown
from loganalyzer.sniff import load_sources

from fixtures import fixture

# One made-up place, written every way the redactor knows.
NOTATIONS = {
    "Android, Location[": "📍 Location[fused 12.345678,-98.765432 hAcc=5]",
    "iOS, <lat,lon>": "📍<+12.34567890,-98.76543210> +/- 5.00m",
    "a geofence, @ lat,lon": "🎈 SLC moving geofence EXIT @ 12.345678,-98.765432 done",
    "the polygon's circle": "[MiniBall] Minimum Enclosing Circle: 12.345678 / -98.765432, radius: 153.207",
    "a region, coordinate:": "🔵 monitoring region coordinate: 12.345678,-98.765432, radius: 150.0",
    "a region, radius then pair": "🟢  Start monitoring stationary region (radius: 150.0m 12.345678,-98.765432 hAcc=10.0)",
    "JSON by key": '{"latitude":12.345678,"longitude":-98.765432}',
    "key=value": "home check lat=12.345678 lng=-98.765432 acc=4.5",
    "well-known text": "POLYGON((-98.765432 12.345678, -98.765432 12.345678))",
    "hemisphere letters": "at 12.345678N 98.765432W now",
}
# What the SDK writes a position after, in its own lines. A capture cut off mid-record
# ends in one of these.
SDK_SHAPES = ["Android, Location[", "iOS, <lat,lon>", "a geofence, @ lat,lon", "the polygon's circle",
              "a region, coordinate:", "a region, radius then pair"]
# Two decimals or more of either half of that place.
LEAK = re.compile(r"(?<![\d.])(?:12\.34|98\.76)")

ANDROID_HEAD = ("07-04 20:35:37.185 DEBUG [LifecycleManager onWindowFocusChanged] ☯️ onWindowFocusChanged: true\n"
                "07-04 20:35:37.187 INFO [TSScheduleManager cancelOneShot] \n  ⏰ Cancel OneShot: TERMINATE_EVENT\n")
ANDROID_LAST = "07-04 20:35:42.000 DEBUG [LifecycleManager onWindowFocusChanged] ☯️ onWindowFocusChanged: false\n"
IOS_HEAD = ("2026-07-28 12:10:34.014 🔵 -[TSConfig setupModuleObservation]_block_invoke_3 KVO wiring a.b\n\n"
            "2026-07-28 12:10:34.276 🔵 -[TSHttpService armFlushWatchdog] watchdog_armed timeout=60.000\n\n")


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory):
    """Capture text -> the analysis, as `analyze_files` makes it (records assembled,
    annotated and classified against the shipped vocabulary)."""
    vocab = Vocabulary.load(VOCAB_DIR)
    matcher = Matcher(vocab)
    folder = tmp_path_factory.mktemp("captures")

    def run(text: str):
        log = folder / "capture.log"
        log.write_text(text, encoding="utf-8")
        _records, _segments, analysis = _pipeline(load_sources([log])[0], vocab, matcher, None)
        return analysis
    return run


def _line(head: str, notation: str, cap: int, k: int) -> str:
    """One line in which the `cap`-th character is the k-th of the notation. A space
    stands before the notation: "xxxPOLYGON((" is a word, not well-known text."""
    pad = cap - k - len(head) - 1
    assert pad >= 0
    return head + "x" * pad + " " + notation + " and then some more text after it"


def _every_cut(notation: str):
    return range(len(notation) + 1)


# ═════════════════════════════════════════════════════════════════════════════
# 1. Each place the analysis cuts
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("what", sorted(NOTATIONS))
def test_wo_235_the_final_record_gives_up_no_half_position(what, pipeline):
    """The final record is kept to 1,000 characters and quoted."""
    notation = NOTATIONS[what]
    for k in _every_cut(notation):
        record = _line("07-04 20:35:41.000 INFO [Logger log] ", notation, TAIL_RECORD_CHARS, k)
        analysis = pipeline(ANDROID_HEAD + record + "\n")
        assert len(analysis.end_state.tail_record) == TAIL_RECORD_CHARS and analysis.end_state.tail_record_whole == record
        assert not LEAK.search(render_markdown(analysis)), (what, k)


@pytest.mark.parametrize("what", sorted(NOTATIONS))
def test_wo_235_the_final_record_of_an_ios_capture_gives_up_no_half_position(what, pipeline):
    notation = NOTATIONS[what]
    for k in _every_cut(notation):
        record = _line("2026-07-28 13:36:28.000 🔵 -[TSLog log] ", notation, TAIL_RECORD_CHARS, k)
        analysis = pipeline(IOS_HEAD + record + "\n\n")
        assert analysis.header.platform == "ios" and len(analysis.end_state.tail_record) == TAIL_RECORD_CHARS
        assert not LEAK.search(render_markdown(analysis)), (what, k)


@pytest.mark.parametrize("what", sorted(NOTATIONS))
def test_wo_235_the_last_auth_line_gives_up_no_half_position(what, pipeline):
    """The first line of the last authorization record is kept to 200 characters."""
    notation = NOTATIONS[what]
    for k in _every_cut(notation):
        record = _line("07-04 20:35:41.000 INFO [Logger log] license ", notation, LAST_AUTH_CHARS, k)
        analysis = pipeline(ANDROID_HEAD + record + "\n" + ANDROID_LAST)
        assert analysis.end_state.last_auth == record[:LAST_AUTH_CHARS] and analysis.end_state.last_auth_whole == record
        assert not LEAK.search(render_markdown(analysis)), (what, k)


@pytest.mark.parametrize("what", sorted(NOTATIONS))
def test_wo_235_an_unknown_line_sample_gives_up_no_half_position(what, pipeline):
    """The first line of each record the vocabulary does not know is kept to 160: a
    novel one as it is, one that reads like a known line gone astray with a note after
    it. The geofence line is such a drift; the polygon's circle is known under any tag,
    so it is no sample at all."""
    notation = NOTATIONS[what]
    sampled = 0
    for k in _every_cut(notation):
        record = _line("07-04 20:35:41.000 INFO [ZzNoSuchClass zzNoSuchMethod] ", notation, UNKNOWN_SAMPLE_CHARS, k)
        analysis = pipeline(ANDROID_HEAD + record + "\n" + ANDROID_LAST)
        u = analysis.unknowns
        if u.novel_examples:
            assert u.novel_examples == [record[:UNKNOWN_SAMPLE_CHARS]] and u.novel_examples_whole == [record]
        elif u.drift_examples:
            assert u.drift_examples[0].startswith(record[:UNKNOWN_SAMPLE_CHARS] + "  (probable drift of ")
            assert u.drift_examples_whole == [record]
        sampled += bool(u.novel_examples or u.drift_examples)
        assert not LEAK.search(render_markdown(analysis)), (what, k)
    assert sampled in (0, len(notation) + 1)
    assert sampled or what == "the polygon's circle"


def test_wo_235_a_gap_keeps_the_whole_line_it_cut(monkeypatch):
    """The record that bounds a gap is quoted by its first message line. One with no
    message line is quoted by its raw first line, cut to 160: no committed capture has
    one, so the analysis is told that none of its records has a message line."""
    source = fixture("car")
    if source is None:
        pytest.skip("no car capture")
    monkeypatch.setattr(analyze_module, "_content_lines", lambda rec, n=2: [])
    from loganalyzer.records import assemble
    from loganalyzer.segments import split_segments
    src = load_sources([Path(source)])[0]
    records = assemble(src.platform, src.text, 2026)
    analysis = analyze_module.analyze(records, split_segments(records, {}), [src])
    cut = [g for g in analysis.timeline.gaps if g.evidence_whole is not None]
    assert cut, "the car capture has no gap that quotes a record"
    for gap in cut:
        assert gap.evidence == gap.evidence_whole[:GAP_EVIDENCE_CHARS]


@pytest.mark.parametrize("what", sorted(NOTATIONS))
def test_wo_235_a_gap_s_evidence_gives_up_no_half_position(what, pipeline):
    """As the digest prints it: a gap whose evidence is such a cut line."""
    notation = NOTATIONS[what]
    analysis = pipeline(ANDROID_HEAD + ANDROID_LAST)
    # The table shows 110 characters of the redacted text, fewer than the analysis keeps.
    # So its cut shows only where redaction has shortened what stands before it: a long
    # address becomes "URL-1".
    address = "https://tracker.example.invalid/" + "a" * 27 + " "     # 60 characters, 5 once aliased
    for k in _every_cut(notation):
        whole = _line(address, notation, GAP_EVIDENCE_CHARS, k)
        assert len(Redactor().redact(whole[:GAP_EVIDENCE_CHARS])) < 110
        analysis.timeline.gaps = [Gap(
            start_ts="2026-07-04 20:35:42.000", end_ts="2026-07-04 21:35:41.000", duration_s=3599.0,
            classification="death", before_seq=2, after_seq=3, app_state="background",
            evidence=whole[:GAP_EVIDENCE_CHARS], evidence_whole=whole)]
        assert not LEAK.search(render_markdown(analysis)), (what, k)


def test_wo_235_a_drift_sample_keeps_its_note(pipeline):
    """A drift sample is the cut line and a note. The line is redacted whole and cut;
    the note still follows it."""
    note = "  (probable drift of TSLocationManager.x#1)"
    whole = _line("07-04 20:35:41.000 INFO [TSLocationManager x] ", NOTATIONS["Android, Location["],
                  UNKNOWN_SAMPLE_CHARS, 30)                       # the cap falls inside the longitude
    assert whole[:UNKNOWN_SAMPLE_CHARS].endswith("12.345678,-98")
    analysis = pipeline(ANDROID_HEAD + ANDROID_LAST)
    analysis.unknowns.drift_examples = [whole[:UNKNOWN_SAMPLE_CHARS] + note]
    analysis.unknowns.drift_examples_whole = [whole]
    digest = render_markdown(analysis)
    assert not LEAK.search(digest)
    # Redacted whole, then cut where the analysis cut: the alias is there, and what
    # came after the position in the line now fits before the cap.
    assert Redactor().redact(whole)[:UNKNOWN_SAMPLE_CHARS] + note in digest
    assert "📍 Location[fused COORD-A hAcc" in digest


def test_wo_235_an_analysis_built_by_hand_is_still_redacted(pipeline):
    """`analyze` fills the whole texts. An Analysis put together some other way has only
    the cut ones, and the digest redacts those as it always did."""
    analysis = pipeline(ANDROID_HEAD + "07-04 20:35:41.000 INFO [Logger log] " + NOTATIONS["JSON by key"] + "\n")
    stripped = dataclasses.replace(
        analysis,
        end_state=dataclasses.replace(analysis.end_state, tail_record_whole="", last_auth_whole=None),
        unknowns=dataclasses.replace(analysis.unknowns, drift_examples_whole=None, novel_examples_whole=None))
    digest = render_markdown(stripped)
    assert not LEAK.search(digest) and '"latitude":COORD-A' in digest


# ═════════════════════════════════════════════════════════════════════════════
# 2. digest.json is what it was
# ═════════════════════════════════════════════════════════════════════════════

def _keys(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key
            yield from _keys(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _keys(value)


def test_wo_235_digest_json_keeps_the_cut_texts_and_gains_no_field(pipeline):
    """It is local and not redacted, and other tools read it. The whole texts are for
    the digest alone."""
    record = _line("07-04 20:35:41.000 INFO [Logger log] license ", NOTATIONS["JSON by key"], TAIL_RECORD_CHARS, 5)
    analysis = pipeline(ANDROID_HEAD + "07-04 20:35:40.000 INFO [ZzNoSuchClass zzNoSuchMethod] " + "y" * 300 + "\n"
                        + record + "\n")
    mirror = render_json(analysis)
    assert not [key for key in _keys(mirror) if key.endswith("_whole")]
    assert mirror["end_state"]["tail_record"] == record[:TAIL_RECORD_CHARS]
    assert mirror["end_state"]["last_auth"] == record[:LAST_AUTH_CHARS]
    assert [len(sample) for sample in mirror["unknowns"]["novel_examples"]] == [UNKNOWN_SAMPLE_CHARS]
    # and nothing else went missing: every other field of the analysis is there
    fields = {f.name for f in dataclasses.fields(analysis.end_state)} - {"last_auth_whole", "tail_record_whole"}
    assert set(mirror["end_state"]) == fields


# ═════════════════════════════════════════════════════════════════════════════
# 3. A capture that ends inside a position
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("what", SDK_SHAPES)
def test_wo_235_a_text_that_ends_inside_one_of_the_sdk_s_shapes(what):
    notation = NOTATIONS[what]
    for k in _every_cut(notation):
        out = Redactor().redact(notation[:k])
        assert not LEAK.search(out), (what, k, out)


@pytest.mark.parametrize("what", SDK_SHAPES)
def test_wo_235_a_capture_cut_off_mid_record_gives_up_no_half_position(what, pipeline):
    """The log stops where the device stopped writing it. The final record is quoted
    whole, and it ends in half a position."""
    notation = NOTATIONS[what]
    for k in _every_cut(notation):
        text = ANDROID_HEAD + "07-04 20:35:41.000 DEBUG [TSLocationManager onLocationResult] \n  " + notation[:k]
        assert not LEAK.search(render_markdown(pipeline(text))), (what, k)


def test_wo_235_a_slice_of_a_capture_cut_off_mid_record(tmp_path, capsys):
    log = tmp_path / "capture.log"
    log.write_text(ANDROID_HEAD + "07-04 20:35:41.000 DEBUG [TSLocationManager onLocationResult] \n"
                   "  📍 Location[fused 12.345678,-98.7", encoding="utf-8")
    assert main([str(log), "--slice", "07-04 20:35:41±2s"]) == 0
    sliced = capsys.readouterr().out
    assert not LEAK.search(sliced) and "Location[fused COORD-A" in sliced


@pytest.mark.parametrize("text", [
    "╟─ A: 12.345678,-98.765432",                       # the two rows of a comparison
    "🟩 [3] 12.345678,-98.765432",                      # a numbered row
    "last location: 12.345678,-98.765432",
])
def test_wo_235_any_pair_is_covered_once_its_second_number_has_begun(text):
    """These lines write a position after words that could as well stand before a
    distance, so a lone number at their end is left. From the first digit of the
    second number on, it is a pair."""
    begun = text.index(",") + 2                         # the comma, and a sign or a digit
    for k in range(begun + 1, len(text) + 1):
        out = Redactor().redact(text[:k])
        assert not LEAK.search(out), (k, out)


def test_wo_235_half_a_position_is_recorded_as_a_half():
    red = Redactor()
    assert red.redact("📍 Location[fused 12.345678,-98.7") == "📍 Location[fused COORD-A"
    assert red.redact("📍<+12.34567890,-98.76") == "📍<COORD-B"
    assert red.redact("📍<+12.3456") == "📍<COORD-C"
    assert red.mapping() == {"COORD-A": "12.345678,?", "COORD-B": "12.34567890,?", "COORD-C": "12.3456,?"}


# ═════════════════════════════════════════════════════════════════════════════
# 4. What the end-of-text rule must leave alone
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("text", [
    '  "odometer": 1520.250,',                         # a line of a JSON dump ends on a comma
    '  "odometerError": 12.345,',
    "took 0.125, 3 tries",
    "took 12.345 of 98.",
    "retry in < 5",
    "Android API level < 9.",
    "requires iOS < 15.5",                             # a sentence can end on a version
    "hAcc=5.1234",
    "ratio 12.345 / 2",                                # a slash only after the SDK's own words
    "speed 1.23 mps / course 271.12",
    "@ 12-13-26, 5:53:04 PM Eastern Standard Time",    # what follows "@" on an iOS line
    "radius: 153.207",
    "version 4.8.1",
])
def test_wo_235_what_ends_a_text_and_is_not_a_position_is_left(text):
    assert Redactor().redact(text) == text


def test_wo_235_the_rule_is_for_the_end_of_a_text_only():
    """In the middle of a text nothing is cut short: a whole pair is a pair, and a
    number and a comma are a number and a comma."""
    red = Redactor()
    text = "📍 Location[fused 12.345678,\n  next line  98.5 m"
    assert red.redact(text) == text
    assert red.redact("@ 12.345678,-98.765432 then @ 45.5 mph") == "@ COORD-A then @ 45.5 mph"
