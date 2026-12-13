"""WO-232 — digest.md aliases a position however it is written, and names its
source by file name.

The SDK writes a position two ways, `<+lat,+lon>` and `lat,lon`, and those were
the two the redactor knew. An app's own log lines and a server's response text
reach the log too, through the SDK, and they write a position as JSON, as
`lat=`/`lng=` values, as an NSDictionary dump. Those stood in clear in the file
labelled "redacted", beside the full path of the log.

Layers:
1. End to end, through `analyze_files` and the CLI's `--slice`, on a committed
   capture of each platform with such records appended. An alias must stand
   where each value stood: a digest that merely fails to quote a record would
   pass a test that only looked for the absence of the numbers.
2. One case per written form.
3. What counts as a key, and what a value alone is worth.
4. Which latitude goes with which longitude.
5. Numbers that are not positions: the digest exists to show those.
6. The Sources table.

Every coordinate here is made up.
"""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path

import pytest

from loganalyzer.analyze import analyze
from loganalyzer.cli import analyze_files, main
from loganalyzer.emit.digest import Redactor, render_markdown
from loganalyzer.records import assemble
from loganalyzer.segments import split_segments
from loganalyzer.sniff import load_sources

from fixtures import fixture

LAT, LON = "12.345678", "-98.765432"
PAIR = f"{LAT},{LON}"


def _digest_dir(out_root: Path) -> Path:
    (found,) = [d for d in out_root.iterdir() if (d / "digest.md").exists()]
    return found


def _alias_of(redactor: Redactor, lat: str = LAT, lon: str = LON) -> str:
    """The alias this place has when it is written the SDK's way."""
    return redactor.redact(f"{lat},{lon}")


# ═════════════════════════════════════════════════════════════════════════════
# 1. End to end
# ═════════════════════════════════════════════════════════════════════════════

# Record shapes the SDK writes, carrying text it did not: a server's reply, an
# app's own line. The last record of a capture is quoted by the digest, so each
# tail ends on one.
ANDROID_TAIL = (
    "07-04 20:44:50.000 WARN [HttpService onResponse] \n"
    '  ⚠️  Response: 422, {"error":"rejected","coords":{"latitude":12.345678,"longitude":-98.765432}}\n'
    "07-04 20:44:51.000 INFO [Logger log] home check lat=21.212121 lng=-87.878787\n"
    "07-04 20:44:52.000 ERROR [Logger log] geofence "
    '{"identifier":"x","latitude":31.313131,"loiteringDelay":0,"longitude":-71.717171,"radius":200}\n'
)
IOS_TAIL = (
    "2026-07-28 13:36:27.000 ⚠️ -[TSHttpResponse handleResponse] Response: 422, "
    '{"error":"rejected","coords":{"latitude":12.345678,"longitude":-98.765432}}\n\n'
    "2026-07-28 13:36:28.000 🔵 -[TSLog log] home check lat=21.212121 lng=-87.878787\n\n"
    "2026-07-28 13:36:29.000 ❌ -[TSLocation initWithPayload:] Failed to find a TSLocation in the payload {\n"
    '    latitude = "31.313131";\n'
    '    longitude = "-71.717171";\n'
    "}\n\n"
)
MADE_UP = ["12.345678", "98.765432", "21.212121", "87.878787", "31.313131", "71.717171"]
CAPTURES = {
    "slc": (ANDROID_TAIL, "07-04 20:44:51±2s"),
    "bike": (IOS_TAIL, "2026-07-28 13:36:28±2s"),
}


def _capture(name: str, tmp_path: Path) -> Path:
    """The committed capture with the tail appended, filed where a real one is:
    under an account's folder and a customer's."""
    source = fixture(name)
    if source is None:
        pytest.skip(f"no {name} capture")
    raw = Path(source).read_bytes()
    text = (gzip.decompress(raw) if str(source).endswith(".gz") else raw).decode("utf-8")
    folder = tmp_path / "Users" / "jane.roe" / "Clients" / "acme-logistics"
    folder.mkdir(parents=True)
    log = folder / "capture.log"
    log.write_text(text + CAPTURES[name][0], encoding="utf-8")
    return log


@pytest.mark.parametrize("name", sorted(CAPTURES))
def test_wo_232_no_position_written_by_key_survives_in_the_digest(name, tmp_path):
    out = tmp_path / "out"
    analyze_files([_capture(name, tmp_path)], out, want_map=False)
    digest = (_digest_dir(out) / "digest.md").read_text(encoding="utf-8")
    assert not [number for number in MADE_UP if number in digest]
    # The capture's last record is quoted, so its two values must be there as an alias.
    assert len(re.findall(r'"?longitude"? ?[:=] ?"?COORD-[A-Z]+', digest)) >= 1, digest[-1500:]


@pytest.mark.parametrize("name", sorted(CAPTURES))
def test_wo_232_no_position_written_by_key_survives_in_a_slice(name, tmp_path, capsys):
    log = _capture(name, tmp_path)
    assert main([str(log), "--slice", CAPTURES[name][1]]) == 0
    sliced = capsys.readouterr().out
    assert not [number for number in MADE_UP if number in sliced]
    assert re.search(r'"latitude":(COORD-[A-Z]+),"longitude":\1', sliced)          # the server's reply
    assert re.search(r"lat=(COORD-[A-Z]+) lng=\1", sliced)                          # the app's own line
    assert len(set(re.findall(r"COORD-[A-Z]+", sliced))) >= 3                       # three places, three aliases


def test_wo_232_no_redact_changes_nothing(tmp_path):
    """The unredacted digest is the local one, and says so in its title."""
    out = tmp_path / "out"
    log = _capture("slc", tmp_path)
    analyze_files([log], out, want_map=False, redact=False)
    digest = (_digest_dir(out) / "digest.md").read_text(encoding="utf-8")
    assert '"latitude":31.313131,"loiteringDelay":0,"longitude":-71.717171' in digest
    assert str(log) in digest


# ═════════════════════════════════════════════════════════════════════════════
# 2. One case per written form
# ═════════════════════════════════════════════════════════════════════════════

# (what, text, the same place as the SDK writes it?) — the last is False where
# the form cannot say which place it is: one half only.
FORMS = [
    ("JSON", '{"coords":{"latitude":12.345678,"longitude":-98.765432,"accuracy":5.1}}'),
    ("JSON with spaces", '{"latitude": 12.345678, "longitude": -98.765432}'),
    ("JSON, values quoted", '{"lat":"12.345678","lon":"-98.765432"}'),
    ("JSON inside a JSON string", r'body={\"latitude\":12.345678,\"longitude\":-98.765432}'),
    ("JSON, keys sorted, another key between",
     '{"identifier":"x","latitude":12.345678,"loiteringDelay":0,"longitude":-98.765432,"radius":200}'),
    ("JSON, an object between", '{"latitude":12.345678,"extras":{"a":[1,2]},"longitude":-98.765432}'),
    ("JSON, longitude first", '{"longitude":-98.765432,"latitude":12.345678}'),
    ("GeoJSON", '"coordinates":[-98.765432,12.345678]'),
    ("key=value", "home check lat=12.345678 lng=-98.765432 acc=4.5"),
    ("key=value with commas", "latitude=12.345678, longitude=-98.765432, speed=3.2"),
    ("form-encoded", "lat=12.345678&lon=-98.765432&id=7"),
    ("upper case", "LAT=12.345678 LON=-98.765432"),
    ("NSDictionary", 'latitude = "12.345678"; longitude = "-98.765432";'),
    ("NSDictionary over lines", '{\n    latitude = "12.345678";\n    longitude = "-98.765432";\n}'),
    ("Swift", "CLLocationCoordinate2D(latitude: 12.345678, longitude: -98.765432)"),
    ("Kotlin", "Coords(latitude=12.345678, longitude=-98.765432, speed=3.25)"),
    ("JavaScript console", "{ latitude: 12.345678, longitude: -98.765432 }"),
    ("Python", "{'latitude': 12.345678, 'longitude': -98.765432}"),
    ("PHP print_r", "[latitude] => 12.345678 [longitude] => -98.765432"),
    ("plist", "<key>latitude</key><real>12.345678</real><key>longitude</key><real>-98.765432</real>"),
    ("XML", "<latitude>12.345678</latitude><longitude>-98.765432</longitude>"),
    ("words", "at latitude 12.345678 longitude -98.765432"),
    ("an explicit plus sign", "latitude=+12.345678 longitude=-98.765432"),
    ("a prefix on both keys", "centerLatitude=12.345678 centerLongitude=-98.765432"),
    ("lat and long", "lat: 12.345678, long: -98.765432"),
    ("hemisphere letters", "12.345678N 98.765432W"),
    ("hemisphere letters, degree signs", "12.345678° N, 98.765432° W"),
    ("hemisphere letters first", "N 12.345678, W 98.765432"),
    ("key and a bare pair", "latlng=12.345678,-98.765432"),
    ("lat/lng: (pair)", "lat/lng: (12.345678,-98.765432)"),
    ("a slash between the two", "lat/lng: 12.345678/-98.765432"),
    ("well-known text, a point", "POINT(-98.765432 12.345678)"),
    ("well-known text, written latitude first", "POINT (12.345678 -98.765432)"),
    # The SDK's own third shape (Android, a polygon geofence being built).
    ("the SDK's polygon line", "[TSGeofence$Builder build] [MiniBall] Minimum Enclosing Circle: "
                               "12.345678 / -98.765432, radius: 153.207"),
]


@pytest.mark.parametrize("what,text", FORMS, ids=[f[0] for f in FORMS])
def test_wo_232_every_written_form_gives_up_its_position(what, text):
    red = Redactor()
    alias = _alias_of(red)
    out = red.redact(text)
    assert "12.345678" not in out and "98.765432" not in out, out
    # One place, one alias, however it was written: the same one the SDK's own form gets.
    assert set(re.findall(r"COORD-[A-Z]+", out)) == {alias}, out
    assert red.mapping()[alias] == PAIR


def test_wo_232_a_polygon_in_well_known_text_gives_each_corner_its_alias():
    """A comma stands between two corners, not between the halves of one. Read
    as bare pairs, the ring gave up a latitude with the next corner's longitude
    and left its first and last numbers in clear: seen in a customer's log."""
    red = Redactor()
    out = red.redact("Loaded zones: [Zone(id: 7, polygon: POLYGON((-98.765432 12.345678, "
                     "-98.700001 12.300001, -98.600002 12.400002, -98.765432 12.345678)), status: null)]")
    assert out == ("Loaded zones: [Zone(id: 7, polygon: POLYGON((COORD-A, COORD-B, COORD-C, COORD-A)), "
                   "status: null)]")
    assert red.mapping()["COORD-A"] == PAIR              # the ring closes on the alias it opened with


def test_wo_232_a_hemisphere_letter_is_a_sign():
    """South and west are the negative halves. A southern place must not get the
    alias of the northern one with the same digits."""
    red = Redactor()
    south_east = red.redact("-12.345678,98.765432")
    north_east = red.redact("12.345678,98.765432")
    assert red.redact("12.345678S 98.765432E") == south_east != north_east
    assert red.redact("N 12.345678, E 98.765432") == north_east
    assert red.redact("S 12.345678, W 98.765432") == red.redact("-12.345678,-98.765432")


def test_wo_232_each_half_of_a_pair_is_replaced_where_it_stood():
    """The keys, the quotes and everything between stay: the record still reads
    as what it was."""
    out = Redactor().redact('{"identifier":"x","latitude":12.345678,"loiteringDelay":0,"longitude":"-98.765432"}')
    assert out == '{"identifier":"x","latitude":COORD-A,"loiteringDelay":0,"longitude":"COORD-A"}'


def test_wo_232_low_precision_counts_beside_its_keys():
    """A bare `12.3,-98.7` could be anything, and stays. Beside its keys it is a
    position to the nearest ten kilometres."""
    red = Redactor()
    assert red.redact("speed 12.3,-98.7") == "speed 12.3,-98.7"
    assert red.redact('{"latitude":12.3,"longitude":-98.7}') == '{"latitude":COORD-A,"longitude":COORD-A}'


def test_wo_232_redacting_twice_changes_nothing_more():
    red = Redactor()
    once = "\n".join(red.redact(text) for _, text in FORMS)
    assert red.redact(once) == once


# ═════════════════════════════════════════════════════════════════════════════
# 3. What counts as a key, and a value alone
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("text,expected", [
    # The spelled-out names are evidence alone.
    ("latitude: 12.345678 (the rest was cut", "latitude: COORD-A (the rest was cut"),
    ("longitude=-98.765432", "longitude=COORD-A"),
    ("latitude: 12.3", "latitude: COORD-A"),
    # The short ones alone: only at the precision of a position.
    ("lat=12.345678", "lat=COORD-A"),
    ("lng: -98.765432", "lng: COORD-A"),
    ("lat 1.5 ms", "lat 1.5 ms"),
    ("lon=2.25", "lon=2.25"),
    # "long" alone is a word, and a type.
    ("long 98.765432", "long 98.765432"),
    ("isLong=2.345678", "isLong=2.345678"),
])
def test_wo_232_a_value_with_no_partner(text, expected):
    assert Redactor().redact(text) == expected


def test_wo_232_a_half_position_is_recorded_as_a_half():
    red = Redactor()
    red.redact("latitude: 12.345678")
    red.redact("longitude: -98.765432")
    assert red.mapping() == {"COORD-A": "12.345678,?", "COORD-B": "?,-98.765432"}


@pytest.mark.parametrize("text", [
    "flat=12.345678 FLAT=12.345678",
    "along: 3.14159 nylon 12.345678 Babylon=45.123456",
    "platitude 12.345678",
    "latency 12.345678 lateral=1.234567 longer: 98.765432",
    "xlat=12.345678 oblong=98.765432",
    "latitude: 45 longitude: -73",                      # no decimal point: not a fix
    "latitude: 123.456789",                             # not a latitude
    "longitude: 200.123456",                            # not a longitude
    "latitude=nil longitude=<null>",
    "latitude: 10.0.0.1",                               # an address, not a number
])
def test_wo_232_what_is_not_a_coordinate_key_is_left(text):
    assert Redactor().redact(text) == text


# ═════════════════════════════════════════════════════════════════════════════
# 4. Which latitude goes with which longitude
# ═════════════════════════════════════════════════════════════════════════════

def _aliases(text: str) -> list[str]:
    return re.findall(r"COORD-[A-Z]+", Redactor().redact(text))


def test_wo_232_two_positions_in_one_line_stay_two():
    assert _aliases("from lat=1.111111 lng=2.222222 to lat=3.333333 lng=4.444444") == [
        "COORD-A", "COORD-A", "COORD-B", "COORD-B"]


def test_wo_232_a_list_of_objects_pairs_inside_each():
    text = ('[{"identifier":"a","latitude":1.111111,"loiteringDelay":0,"longitude":2.222222},'
            '{"identifier":"b","latitude":3.333333,"loiteringDelay":0,"longitude":4.444444}]')
    assert _aliases(text) == ["COORD-A", "COORD-A", "COORD-B", "COORD-B"]


def test_wo_232_a_pair_does_not_reach_out_of_its_object():
    """The inner latitude has no partner in its own object, and the outer
    longitude none in its own: two halves, not one place."""
    red = Redactor()
    red.redact('{"origin":{"latitude":1.111111},"longitude":2.222222}')
    assert sorted(red.mapping().values()) == ["1.111111,?", "?,2.222222"]


def test_wo_232_prefixes_pair_like_with_like():
    red = Redactor()
    out = red.redact("startLat=1.111111 startLng=2.222222 endLat=3.333333 endLng=4.444444")
    assert out == "startLat=COORD-A startLng=COORD-A endLat=COORD-B endLng=COORD-B"
    # A dump of the geofences table: three latitude columns before the first longitude.
    red = Redactor()
    red.redact("latitude=12.345678, sin_latitude=0.213, cos_latitude=0.977, "
               "longitude=-98.765432, sin_longitude=-0.988, cos_longitude=-0.152")
    assert red.mapping()["COORD-A"] == PAIR


def test_wo_232_a_stray_bracket_costs_a_pairing_and_never_a_mask():
    out = Redactor().redact("lat=12.345678 :) lng=-98.765432")
    assert "12.345678" not in out and "98.765432" not in out
    assert out == "lat=COORD-A :) lng=COORD-B"


# ═════════════════════════════════════════════════════════════════════════════
# 5. Numbers that are not positions
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("text", [
    "accuracy=5.123456 speed=12.345678 heading=271.123456 odometer=12345.678901 battery=0.875000",
    '{"accuracy":5.1,"speed":1.25,"heading":271.4,"altitude":123.456789,"odometer":1520.25}',
    "📍 Location[fused acy: 5.0m, age: 0s] version 4.8.1 build 4.5.0",
    "CREATE TABLE IF NOT EXISTS geofences (identifier TEXT NOT NULL UNIQUE, latitude DOUBLE NOT NULL, "
    "sin_latitude DOUBLE NOT NULL, longitude DOUBLE NOT NULL, radius DOUBLE NOT NULL)",
    "-[TSGeofenceDAO allWithinRadius:latitude:longitude:limit:] No geofences in proximity of 1000 meters",
    "java.lang.Double latitude -> b",
    "took 0.250 s, drew 1.500 W",
    "stationaryRadius (25 m) Δd: 12.345678",
    "07-04 20:44:52.000 INFO [TSLocationManager] elapsed 12.345 of 98.765",
    "(speed -1.00 mps / course -1.00) Found 3 / 10 within 1000 m, ratio 0.5 / 0.25",
    "[MiniBall] squared_radius: 2.345678, corrected radius: 153.207",
    "POINT of no return: 12.345678 98.765432",          # not well-known text: no bracket
])
def test_wo_232_numbers_that_are_not_positions_are_unchanged(text):
    assert Redactor().redact(text) == text


def test_wo_232_the_numbers_beside_a_position_are_unchanged():
    out = Redactor().redact('{"latitude":12.345678,"longitude":-98.765432,"accuracy":5.123456,"speed":12.345678}')
    assert out == '{"latitude":COORD-A,"longitude":COORD-A,"accuracy":5.123456,"speed":12.345678}'


# ═════════════════════════════════════════════════════════════════════════════
# 6. The Sources table
# ═════════════════════════════════════════════════════════════════════════════

def test_wo_232_the_redacted_digest_names_its_source_by_file_name(tmp_path):
    """The path a log was given holds an account name and often a customer's.
    digest.json, which stays on the machine, keeps it."""
    out = tmp_path / "out"
    log = _capture("slc", tmp_path)
    analyze_files([log], out, want_map=False)
    digest_dir = _digest_dir(out)
    digest = (digest_dir / "digest.md").read_text(encoding="utf-8")
    assert "| capture.log | text | android |" in digest
    for folder in ("jane.roe", "acme-logistics", "Clients", str(tmp_path)):
        assert folder not in digest, folder
    sources = json.loads((digest_dir / "digest.json").read_text(encoding="utf-8"))["header"]["sources"]
    assert [s["path"] for s in sources] == [str(log)]


def test_wo_232_two_sources_of_one_name_are_told_apart_without_their_folders(tmp_path):
    """The CLI gives each log a digest of its own. `analyze` takes several
    sources, and a second copy is then reported as a duplicate OF the first:
    that note names a path too."""
    first = _capture("slc", tmp_path)
    other = tmp_path / "Users" / "jane.roe" / "Clients" / "globex" / "capture.log"
    other.parent.mkdir(parents=True)
    other.write_bytes(first.read_bytes())
    sources = load_sources([first, other])
    assert [s.duplicate_of for s in sources] == [None, first]
    records = assemble(sources[0].platform, sources[0].text, 2026)
    analysis = analyze(records, split_segments(records, {}), sources)

    digest = render_markdown(analysis)
    assert "| capture.log | text |" in digest and "| capture.log (2) | text |" in digest
    assert "duplicate of capture.log |" in digest
    for folder in ("jane.roe", "acme-logistics", "globex"):
        assert folder not in digest, folder

    local = render_markdown(analysis, redact=False)
    assert f"| {first} | text |" in local and f"duplicate of {first}" in local
