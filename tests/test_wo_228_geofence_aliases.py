"""WO-228 — digest.md aliases every geofence identifier.

digest.md is the artifact labelled "redacted — safe to share", and the one that
gets pasted into public issues. A geofence is named by the app's developer,
often after a place or a person, so an identifier left in clear there is the
redaction failing at the one thing the file is for.

Layers:
1. End to end, through `analyze_files` and the CLI's `--slice`, on the
   committed captures. An earlier test registered identifiers with the redactor
   by hand, and so never noticed that the digest path did not.
2. One case per record shape that carries an identifier, on both platforms.
   Each case is also classified against the vocabulary: a case the vocabulary
   does not recognise is not a line the SDK writes, and proves nothing.
3. All-digit identifiers, which cannot be replaced wherever they stand without
   rewriting every other number in a quoted record.
4. The Android lines that only a tag tells from an app's own, in a capture
   whose tags say nothing.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from loganalyzer.classify import Matcher, Vocabulary
from loganalyzer.cli import VOCAB_DIR, analyze_files, main
from loganalyzer.emit.digest import Redactor, redact_slice, register_from_records
from loganalyzer.model import ANDROID, IOS
from loganalyzer.records import assemble
from loganalyzer.structs import annotate, geofence_spans

from fixtures import fixture

# Every geofence identifier each committed capture contains.
SLC_IDS = [
    "LP-1782137436", "LP-1783136090", "LP-1783136505", "LP-1783136510",
    "LP-1783136515", "LP-1783136519", "LP-1783136524", "LP-1783136531",
]
FIXTURE_IDS = {"slc": SLC_IDS, "slc-walk": SLC_IDS, "bike": ["Test"], "car": ["Test"]}


def _whole(identifier: str, text: str) -> bool:
    """Is the identifier in the text as a token of its own? ("Test" is not in
    "isTest".)"""
    return re.search(rf"(?<![\w-]){re.escape(identifier)}(?![\w-])", text) is not None


def _digest_dir(out_root: Path) -> Path:
    (found,) = [d for d in out_root.iterdir() if (d / "digest.md").exists()]
    return found


# ═════════════════════════════════════════════════════════════════════════════
# 1. End to end on the committed captures
# ═════════════════════════════════════════════════════════════════════════════

# One capture per call: given together, `slc` is skipped as a duplicate of
# `slc-walk` and would never be checked.
@pytest.mark.parametrize("name", sorted(FIXTURE_IDS))
def test_wo_228_no_identifier_survives_in_the_digest(name, tmp_path):
    analyze_files([fixture(name)], tmp_path, want_map=False)
    out = _digest_dir(tmp_path)
    digest = (out / "digest.md").read_text()
    aliases = json.loads((out / "aliases.local.json").read_text())

    survivors = [i for i in FIXTURE_IDS[name] if _whole(i, digest)]
    assert not survivors, f"{name}: in clear in digest.md: {survivors}"

    # Every identifier in the capture has an alias, whether or not this digest
    # happens to quote a record that carries it: the same redactor serves every
    # --slice, and what a digest quotes changes with the capture.
    aliased = {v for k, v in aliases.items() if k.startswith("GF-")}
    assert aliased == set(FIXTURE_IDS[name])


def test_wo_228_the_digest_quotes_an_alias_where_the_identifier_stood(tmp_path):
    """The `slc` capture's digest quotes a warning whose `id=` row names a
    geofence that no transition record ever does."""
    analyze_files([fixture("slc")], tmp_path, want_map=False)
    out = _digest_dir(tmp_path)
    aliases = json.loads((out / "aliases.local.json").read_text())
    alias = next(k for k, v in aliases.items() if v == "LP-1783136090")
    assert f"╟─ id={alias}" in (out / "digest.md").read_text()


def test_wo_228_slice_gives_an_identifier_the_alias_the_digest_gives_it(tmp_path, capsys):
    """A slice is read beside its digest, so `GF-3` has to be the same geofence
    in both. The slice below holds two of the capture's record shapes: the
    monitoring list (all eight identifiers) and the `id=` row."""
    path = str(fixture("slc"))
    assert main([path, "--out", str(tmp_path), "--no-map", "--no-open"]) == 0
    aliases = json.loads((_digest_dir(tmp_path) / "aliases.local.json").read_text())
    by_id = {v: k for k, v in aliases.items() if k.startswith("GF-")}
    capsys.readouterr()

    assert main([path, "--slice", "07-04 20:38:51±1s"]) == 0
    sliced = capsys.readouterr().out

    assert not [i for i in SLC_IDS if i in sliced]
    assert f"╟─ id={by_id['LP-1783136090']}" in sliced
    for identifier in SLC_IDS:
        assert re.search(rf"╟─ 🎾\s+{by_id[identifier]}\n", sliced), identifier


def test_wo_228_no_redact_writes_no_geofence_aliases(tmp_path):
    """aliases.local.json un-redacts the digest beside it. An unredacted digest
    has no geofence alias to explain."""
    analyze_files([fixture("slc")], tmp_path, want_map=False, redact=False)
    out = _digest_dir(tmp_path)
    assert "LP-1783136090" in (out / "digest.md").read_text()
    mapping = out / "aliases.local.json"
    if mapping.exists():
        assert not [k for k in json.loads(mapping.read_text()) if k.startswith("GF-")]


# ═════════════════════════════════════════════════════════════════════════════
# 2. One case per record shape
# ═════════════════════════════════════════════════════════════════════════════

A, B = "Acme Depot (Montréal)", "zone=5"     # spaces, punctuation, an "="

def _android(level: str, tag: str, message: str) -> str:
    return f"07-04 13:49:29.123 {level} [{tag}] {message}\n"


def _android_banner(level: str, tag: str, title: str, *rows: str) -> str:
    bar = "═" * 45
    body = "".join(f"╟─ {row}\n" for row in rows)
    return _android(level, tag, f"\n╔{bar}\n║ {title}\n╠{bar}\n{body}╚{bar}")


def _ios(icon: str, tag: str, message: str) -> str:
    return f"2026-07-28 12:37:03.521 {icon} -[{tag}] {message}\n\n"


def _ios_banner(tag: str, message: str) -> str:
    bar = "═" * 59
    return f"2026-07-28 12:37:03.521 \n╔{bar}\n║ -[{tag}] {message}\n╚{bar}\n\n"


LOCATION = ("Location[fused 45.522562,-116.301728 hAcc=17.857 et=+1d7h27m15s18ms "
            "alt=47.8 vAcc=1.7 vel=4.73 sAcc=0.5 bear=10.0 bAcc=45.0]")

# (platform, what the shape is, the record, the identifiers it carries)
SHAPES = [
    # ── Android: banners ─────────────────────────────────────────────────────
    (ANDROID, "event banner, every row",
     _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                     "Geofencing Event: ENTER", A, B), [A, B]),
    (ANDROID, "event banner, polygon's containing geofence",
     _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                     "Geofencing Event: EXIT",
                     f"EXIT containing geofence of Polygon: {A}",
                     f"ENTER containing geofence of Polygon: {B}"), [A, B]),
    (ANDROID, "duplicate ENTER",
     _android_banner("WARN", "GeofencingProcessor handleGeofencingEvent",
                     "Ignoring duplicate geofence ENTER (already inside)",
                     f"id={A}", "entryState=INSIDE", f"📍 Trigger={LOCATION}"), [A]),
    (ANDROID, "spurious EXIT",
     _android_banner("WARN", "GeofencingProcessor handleGeofencingEvent",
                     "Ignoring spurious geofence EXIT (never entered)",
                     f"id={B}", "entryState=OUTSIDE",
                     "reason=spurious EXIT (never entered, stationary)"), [B]),
    (ANDROID, "missed ENTER, ENTER fired",
     _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                     "Geofence transit with missed ENTER — firing ENTER from path evidence",
                     f"id={A}", "reason=path crossed the geofence"), [A]),
    (ANDROID, "missed ENTER, EXIT only",
     _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                     "Geofence transit with missed ENTER — emitting EXIT only",
                     f"id={A}", "reason=no path evidence", "entryState=OUTSIDE"), [A]),
    (ANDROID, "deferred transition",
     _android_banner("WARN", "GeofencingProcessor handleGeofencingEvent",
                     "Deferring geofence transition (untrusted trigger location)",
                     f"id={A}", "transition=EXIT", f"📍 Trigger={LOCATION}",
                     f"📍 LastGood={LOCATION}"), [A]),
    (ANDROID, "deferred transition ignored",
     _android_banner("WARN", "GeofencingProcessor interrogateDeferredTriggerLocation",
                     "Ignoring deferred geofence transition after confirm",
                     f"id={A}", "transition=4", "verdict=IGNORE", "reason=still inside",
                     f"📍 Confirm={LOCATION}", f"📍 LastGood={LOCATION}"), [A]),
    (ANDROID, "synthesized transit (4.1.4 to 4.2.2)",
     _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                     "Synthesizing missed-ENTER transit (EXIT-only delivery)",
                     f"id={A}", "entryState=OUTSIDE"), [A]),
    (ANDROID, "trigger vs geofence centre",
     _android_banner("INFO", "GeofencingProcessor logTriggerVsGeofence",
                     f"Trigger vs Geofence center: {A}",
                     f"📍 Trigger={LOCATION}", "dist=212.4m radius=200.0m",
                     "minPossibleDist=194.5m (insideBy=5.5m)",
                     "triggerAge=412ms provider=fused"), [A]),
    (ANDROID, "trigger vs last location",
     _android_banner("INFO", "GeofencingProcessor logLocationDiff",
                     f"Trigger vs last location: {A}",
                     "A: 45.522562,-116.301728 acc=17.857 age=412ms provider=fused",
                     "B: 45.522600,-116.301800 acc=12.0 age=9000ms provider=fused",
                     "distance=7.0m"), [A]),
    (ANDROID, "monitoring list",
     _android_banner("DEBUG", "TSGeofenceManager$EvaluationTask run",
                     "TSGeofenceManager monitoring 3/3 within 1000 meters",
                     f"🟢  {A}", f"🎾  {B}", "🔴  12"), [A, B, "12"]),
    # ── Android: single lines ────────────────────────────────────────────────
    (ANDROID, "upsert",
     _android("INFO", "GeofenceDAO create", f"\n  ✅  UPSERT geofence: {A}"), [A]),
    (ANDROID, "insert (4.0.15)",
     _android("INFO", "GeofenceDAO create", f"\n  ✅  INSERT geofence: {A}"), [A]),
    (ANDROID, "destroyed",
     _android("INFO", "GeofenceDAO destroy", f"\n  ✅  Destroyed geofence: {A}"), [A]),
    (ANDROID, "bare check mark, one per geofence in a batch",
     _android("INFO", "GeofenceDAO create", f"\n  ✅  {A}"), [A]),
    (ANDROID, "insert failed",
     _android("WARN", "GeofenceDAO create",
              f"\n  ⚠️  INSERT geofence failed for '{A}' (id <= 0)"), [A]),
    (ANDROID, "insert, SQLite error",
     _android("ERROR", "GeofenceDAO create",
              f"\n  ‼️  SQLITE ERROR inserting geofence '{A}': disk I/O error"), [A]),
    (ANDROID, "insert, error",
     _android("ERROR", "GeofenceDAO create",
              f"\n  ‼️  ERROR inserting geofence '{A}': null"), [A]),
    (ANDROID, "destroy, not found",
     _android("WARN", "GeofenceDAO destroy", f"\n  ⚠️  Failed to find geofence '{A}'"), [A]),
    (ANDROID, "destroy failed",
     _android("ERROR", "GeofenceDAO destroy",
              f"\n  ‼️  Destroy geofence failed for '{A}': database is locked"), [A]),
    (ANDROID, "destroy, not found (4.0.15)",
     _android("WARN", "GeofenceDAO destroy", f"\n  ⚠️  failed to find {A}"), [A]),
    (ANDROID, "destroy failed (4.0.15)",
     _android("ERROR", "GeofenceDAO destroy", f"\n  ‼️  FAIL {A}"), [A]),
    (ANDROID, "find, SQLite error",
     _android("ERROR", "GeofenceDAO find",
              f"\n  ‼️  SQLITE ERROR find({A}): no such table: geofences"), [A]),
    (ANDROID, "state updated",
     _android("DEBUG", "GeofenceDAO updateState",
              f"Updated geofence state {A} (entry_state=1, hits=43)"), [A]),
    (ANDROID, "state update failed",
     _android("WARN", "GeofenceDAO updateState",
              f"\n  ⚠️  Failed to update geofence state for {A}"), [A]),
    (ANDROID, "state update, SQLite error",
     _android("ERROR", "GeofenceDAO updateState",
              f"\n  ‼️  SQLITE ERROR updating geofence state for {A}: database is locked"), [A]),
    (ANDROID, "transition for an unknown geofence",
     _android("ERROR", "GeofencingProcessor handleGeofencingEvent",
              f"\n  ⚠️  Failed to find Geofence: {A}"), [A]),
    (ANDROID, "no record in the database",
     _android("ERROR", "GeofenceWorker handleGeofencingEvent",
              f"Failed to find geofence record in database: {A}"), [A]),
    (ANDROID, "monitored polygon missing",
     _android("WARN", "TSGeofenceManager start",
              f"\n  ⚠️  Expected to find a monitored-polygon '{A}' in the database "
              "but none was found"), [A]),
    (ANDROID, "stale PENDING_EXIT",
     _android("WARN", "TSGeofence normalizePendingExitIfStale",
              f"\n  ⚠️  Normalizing stale PENDING_EXIT -> OUTSIDE id={A} ageS=97"), [A]),
    (ANDROID, "polygon hit test",
     _android("DEBUG", "TSGeofence isLocationInPolygon", f"--> {A}: 95.0%"), [A]),
    (ANDROID, "transition with no trigger location",
     _android("WARN", "GeofencingProcessor processGeofenceEvent",
              f"\n  ⚠️  Geofence transition with null triggeringLocation <IGNORED>: {A}"), [A]),
    (ANDROID, "monitored geofences persisted",
     _android("DEBUG", "TSGeofenceManager persistMonitoredIdentifiers",
              f"ℹ️  Persist monitored geofences: [{A}, {B}, 12]"), [A, B, "12"]),
    (ANDROID, "monitored polygons persisted",
     _android("DEBUG", "TSGeofenceManager persistMonitoredPolygons",
              f"ℹ️  Persist monitored polygons: {{{A}=true, {B}=false}}"), [A, B]),
    (ANDROID, "deregistration failed",
     _android("WARN", "TSGeofenceManager onFailure",
              f"\n  ⚠️  Failed to deregister re-created geofence(s) [{A}, {B}]: "
              "ApiException: 13: .  Forcing re-registration."), [A, B]),
    # ── iOS ──────────────────────────────────────────────────────────────────
    (IOS, "transition banner",
     _ios_banner("TSGeofenceTransition setTriggerLocation:", f"📢 EXIT Geofence: {A}"), [A]),
    (IOS, "region entered",
     _ios("🟢", "TSGeofenceManager locationManager:didEnterRegion:", A), [A]),
    (IOS, "region exited",
     _ios("🔴", "TSGeofenceManager locationManager:didExitRegion:", A), [A]),
    (IOS, "monitoring stopped",
     _ios("🔴", "TSGeofenceManager stopMonitoringGeofences", A), [A]),
    (IOS, "inserted",
     _ios("🔵", "TSGeofenceDAO doInsert:geofence:", A), [A]),
    (IOS, "destroyed",
     _ios("🔵", "TSGeofenceDAO destroy:", A), [A]),
    (IOS, "state updated",
     "2026-07-28 12:37:03.537 🔵 -[TSGeofenceDAO updateStateForIdentifier:entryState:hits:]"
     f"_block_invoke Updated state for {A} (entry_state=0, state_updated_at=807035823.537, "
     "hits=12)\n\n", [A]),
    (IOS, "state update failed",
     _ios("‼️", "TSGeofenceDAO updateStateForIdentifier:entryState:hits:",
          f"TSGeofenceDAO: Error updating state for {A}: code(5): database is locked"), [A]),
    (IOS, "monitoring failed for a region",
     _ios("⚠️", "TSGeofenceManager locationManager:monitoringDidFailForRegion:withError:",
          f"monitoringDidFailForRegion {A}: Error Domain=kCLErrorDomain Code=5 \"(null)\""),
     [A]),
    (IOS, "transition for an unknown geofence",
     _ios("⚠️", "TSGeofenceManager handleGeofenceEvent:action:",
          f"Failed to find a TSGeofence from monitoredGeofences: {A}"), [A]),
    (IOS, "transition ignored, config unreadable (4.8.0 on)",
     _ios("⚠️", "TSGeofenceManager handleGeofenceEvent:action:",
          f"EXIT {A} ignored: the stored config could not be decrypted and the app has "
          "not called ready()"), [A]),
    (IOS, "transition while tracking is off (4.7.2 on)",
     _ios("🔵", "TSGeofenceManager handleGeofenceEvent:action:",
          f"ENTER {A} while tracking is off: stop monitoring it"), [A]),
    (IOS, "polygon's containing geofence",
     _ios_banner("TSGeofenceManager handleGeofenceEvent:action:",
                 f"ENTER containing geofence of polygon: {A}"), [A]),
    (IOS, "trigger location not fetched",
     _ios("🔵", "TSGeofenceTransition requestTriggerLocation",
          f"Failed to fetch trigger location for action DWELL: {A}"), [A]),
    (IOS, "dwell cancelled",
     _ios("🔴", "TSGeofenceTransition cancelLoitering", f"Geofence DWELL cancelled: {A}"), [A]),
    (IOS, "request label, request started",
     _ios("🟢", "TSLocationRequestService requestLocation:",
          f"[TSGeofenceTransition:EXIT:{A}] maximumAge: 10000"), [A]),
    (IOS, "request label, sample banner",
     _ios_banner("TSSingleLocationRequest trySatisfyWithLocation:now:",
                 f"📍🔎 [TSGeofenceTransition:ENTER:{A}] desiredAccuracy: 10.0 m, "
                 "maximumAge: 10000 ms"), [A]),
    (IOS, "request dump",
     "2026-07-28 12:37:03.521 {\n"
     "    allowStale = 1;\n"
     "    geofenceEvent =     {\n"
     "        action = EXIT;\n"
     "        extras =         {\n"
     "            identifier = \"not the geofence\";\n"
     "            route =             {\n"
     "                stop = 4;\n"
     "            };\n"
     "        };\n"
     "        identifier = \"Acme Depot (Montr\\U00e9al)\";\n"
     "        timestamp = \"2026-07-28T16:37:03.521Z\";\n"
     "    };\n"
     "    label = \"TSGeofenceTransition:EXIT:Acme Depot (Montr\\U00e9al)\";\n"
     "    maximumAge = 10000;\n"
     "}\n\n", [A]),
    (IOS, "region description",
     _ios("⚠️", "TSGeofenceManager stopMonitoringGeofence:",
          f"CLCircularRegion (identifier:'TSGeofenceManager:{A}', "
          "center:<+49.28270000,-123.12070000>, radius:150.00m)"), [A]),
]


@pytest.fixture(scope="module")
def matcher():
    return Matcher(Vocabulary.load(VOCAB_DIR))


# The classifier reads these three as unknown, the real ones in the `bike`
# capture included: an iOS banner or dump carries no tag for it to join on.
UNCLASSIFIED = {"transition banner", "polygon's containing geofence", "request dump"}


@pytest.mark.parametrize("platform,what,text,ids", SHAPES,
                         ids=[f"{p}: {w}" for p, w, _t, _i in SHAPES])
def test_wo_228_every_record_shape_gives_up_its_identifiers(platform, what, text, ids, matcher):
    (rec,) = assemble(platform, text, 2026)
    annotate(rec)
    assert rec.structs.get("geofence_ids") == ids

    # The case is a line the SDK writes: the vocabulary knows it.
    if what not in UNCLASSIFIED:
        assert matcher.classify(rec).status in ("matched", "passthrough"), rec.raw

    red = Redactor()
    out = redact_slice([rec], red)
    alias_of = {v: k for k, v in red.mapping().items()}
    for identifier in ids:
        assert alias_of[identifier] in out
        # ("12" is also in the record's timestamp)
        assert identifier.isdigit() or identifier not in out, out
    assert "Montr" not in out, out           # nor as an ObjC dump escapes it


def test_wo_228_a_record_with_no_identifier_gives_none():
    for platform, text in (
        (ANDROID, _android("INFO", "GeofenceDAO destroyAll", "\n  ✅  Destroyed 4 geofence(s)")),
        (ANDROID, _android("INFO", "GeofenceDAO destroyAll", "\n  ✅  ")),
        (ANDROID, _android("ERROR", "GeofenceDAO destroyAll", "\n  ‼️  FAILED")),
        (ANDROID, _android("WARN", "GeofenceDAO create",
                           "\n  ⚠️  INSERT geofence failed: null/empty identifier")),
        (ANDROID, _android("DEBUG", "TSGeofenceManager persistMonitoredIdentifiers",
                           "ℹ️  Persist monitored geofences: []")),
        (ANDROID, _android_banner("INFO", "GeofencingService handleLocationResult",
                                  "GeofencingService: Proximity evaluator",
                                  f"📍 {LOCATION}, age: 12ms, time: 1783216179560")),
        (IOS, _ios("🔴", "TSGeofenceManager stopMonitoringGeofences", "")),
        (IOS, _ios("‼️", "TSGeofenceDAO destroy:",
                   "TSGeofenceDAO: Error destroying geofence: code(5): database is locked")),
        (IOS, _ios("🔵", "TSTrackingService locationManager:didExitRegion:",
                   "Exit stationary region")),
        (IOS, _ios("🟢", "TSLocationRequestService requestLocation:",
                   "[motionchange] maximumAge: 5000")),
        (IOS, _ios("⚠️", "TSTrackingService locationManager:monitoringDidFailForRegion:withError:",
                   "GEOFENCE MONITORING FAILED FOR REGION CLCircularRegion "
                   "(identifier:'__STATIONARY_REGION__', center:<+49.28270000,-123.12070000>, "
                   "radius:150.00m), Error Domain=kCLErrorDomain Code=5 \"(null)\"")),
    ):
        (rec,) = assemble(platform, text, 2026)
        annotate(rec)
        assert "geofence_ids" not in rec.structs, rec.raw


def test_wo_228_the_transition_struct_is_unchanged():
    """`structs["geofence"]` feeds the transition counts and the map's geofence
    layer, both keyed on `action`. The new shapes are identifiers only, and go
    to a key of their own."""
    text = _android_banner("WARN", "GeofencingProcessor handleGeofencingEvent",
                           "Ignoring spurious geofence EXIT (never entered)",
                           f"id={A}", "entryState=OUTSIDE")
    (rec,) = assemble(ANDROID, text, 2026)
    annotate(rec)
    assert "geofence" not in rec.structs

    text = _android_banner("INFO", "GeofencingProcessor handleGeofencingEvent",
                           "Geofencing Event: ENTER", A, B)
    (rec,) = assemble(ANDROID, text, 2026)
    annotate(rec)
    assert rec.structs["geofence"] == {"action": "ENTER", "identifier": A}


# ═════════════════════════════════════════════════════════════════════════════
# 3. All-digit identifiers
# ═════════════════════════════════════════════════════════════════════════════

DIGITS = (
    _android("DEBUG", "GeofenceDAO updateState",
             "Updated geofence state 12 (entry_state=1, hits=12)").replace("13:49:29.123",
                                                                          "12:12:12.012")
    + _android("INFO", "Logger log", "\n  12 widgets loaded for Home at 12:00")
    + _android("INFO", "GeofenceDAO create", "\n  ✅  UPSERT geofence: Home")
)


def test_wo_228_an_all_digit_identifier_is_aliased_only_where_a_shape_places_it():
    """A geofence named `12` is aliased in the record that names it. The `12`
    of a timestamp, of a hit count and of an app's own log line is not that
    geofence, and stays."""
    records = assemble(ANDROID, DIGITS, 2026)
    for rec in records:
        annotate(rec)
    red = Redactor()
    out = redact_slice(records, red)
    twelve = next(k for k, v in red.mapping().items() if v == "12")

    assert f"07-04 12:12:12.012 DEBUG [GeofenceDAO updateState] " \
           f"Updated geofence state {twelve} (entry_state=1, hits=12)" in out
    assert "12 widgets loaded" in out and "at 12:00" in out


def test_wo_228_any_other_identifier_is_aliased_wherever_it_stands():
    """`Home` is named by one record and mentioned by another the SDK did not
    write. Both are aliased."""
    records = assemble(ANDROID, DIGITS, 2026)
    for rec in records:
        annotate(rec)
    red = Redactor()
    out = redact_slice(records, red)
    home = next(k for k, v in red.mapping().items() if v == "Home")

    assert "Home" not in out
    assert f"widgets loaded for {home} at" in out
    assert f"UPSERT geofence: {home}" in out


def test_wo_228_aliases_follow_the_capture_not_the_slice():
    """Registered over all records, an identifier keeps its alias whichever
    records a slice holds."""
    records = assemble(ANDROID, DIGITS, 2026)
    for rec in records:
        annotate(rec)
    red = Redactor()
    register_from_records(records, red)
    assert red.mapping() == {"GF-1": "12", "GF-2": "Home"}
    assert "UPSERT geofence: GF-2" in redact_slice(records[2:], red)


def test_wo_228_spans_are_found_in_text_that_is_not_a_whole_record():
    """The digest also redacts pieces of records (a first line, an evidence
    cell). A shape that fits on the piece is still found there."""
    text = "Updated geofence state 12 (entry_state=1, hits=12)"
    assert geofence_spans(text) == [(23, 25, "12", True)]
    assert Redactor().redact(text) == "Updated geofence state GF-1 (entry_state=1, hits=12)"


# ═════════════════════════════════════════════════════════════════════════════
# 4. Lines that only a tag tells from an app's own
# ═════════════════════════════════════════════════════════════════════════════

# A minified build's tag, and the logging helper's that many captures carry on
# every record.
NO_TAG = ("m a", "LoggerFacade$Entry log")


@pytest.mark.parametrize("tag", NO_TAG)
@pytest.mark.parametrize("level,message", [
    ("INFO", f"\n  ✅  {A}"),
    ("WARN", f"\n  ⚠️  failed to find {A}"),
    ("ERROR", f"\n  ‼️  FAIL {A}"),
    ("DEBUG", f"--> {A}: 95.0%"),
])
def test_wo_228_a_line_only_its_tag_explains_is_aliased_where_it_stands(tag, level, message):
    """With no tag to say so, `✅ <text>` is probably a geofence and possibly an
    app's own line. It is aliased in place. It is not registered: if it was the
    app's `ready`, that word must not then be rewritten wherever it occurs."""
    text = _android(level, tag, message) + _android("INFO", "Logger log", f"\n  about {A}")
    records = assemble(ANDROID, text, 2026)
    for rec in records:
        annotate(rec)
    assert "geofence_ids" not in records[0].structs

    red = Redactor()
    register_from_records(records, red)
    assert red.mapping() == {}
    out = redact_slice(records, red)
    assert out.count(A) == 1 and f"about {A}" in out
    assert red.mapping() == {"GF-1": A}


def test_wo_228_the_app_logger_s_own_line_is_left_alone():
    for tag in ("TSLog log", "Logger ok"):
        (rec,) = assemble(ANDROID, _android("INFO", tag, "\n  ✅  ready"), 2026)
        assert geofence_spans(rec.raw) == []


def test_wo_228_no_other_check_mark_line_reads_as_an_identifier():
    """Every line the vocabulary knows to open with ✅ is either one of the
    geofence shapes or excluded by name. A harvest that brings a new one fails
    here, before its text can be aliased as if it were a geofence."""
    vocab = yaml.safe_load((VOCAB_DIR / "android.yaml").read_text(encoding="utf-8"))
    opener = re.compile(r"^\\n\\s\*✅\[[^\]]*\]\*")
    seen = 0
    for entry in vocab["entries"]:
        for pattern in entry["patterns"]:
            m = opener.match(pattern)
            if not m or not pattern[m.end():]:
                continue                      # not a ✅ line, or the bare one itself
            seen += 1
            literal = re.sub(r"\(\?s:\.\*\?\)|\(\?:[^)]*\)\??", "7", pattern[m.end():])
            literal = re.sub(r"\\(.)", r"\1", literal)
            (rec,) = assemble(ANDROID, _android(entry["level"], "m a",
                                                f"\n  ✅  {literal}tail"), 2026)
            unsure = [span for span in geofence_spans(rec.raw) if not span[3]]
            assert not unsure, f"{entry['id']}: {literal!r} would be aliased as a geofence"
    assert seen >= 15

