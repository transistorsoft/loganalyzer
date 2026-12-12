"""Stage 2 — embedded-struct mini-parsers.

`annotate(rec)` inspects `Record.raw` and fills `rec.structs` with any
structured payloads it recognizes. Contract (INTERFACES.md): keys present only
when parsed; every parser tolerates truncation and NEVER raises (each parser
is individually wrapped). `raw`/`body` are never mutated.

Keys produced:
  location          dict: lat, lon, acc, speed, course, alt, provider, mock,
                    et (boot-relative elapsed, ms), age_ms, batch_index,
                    time (epoch ms, Android), time_text (iOS locale prose),
                    vacc/sacc/bacc (Android extras)
  locations         list[dict] — set when a record carries >1 location payload
                    or an iOS `N:` batch-indexed pin (A/B comparison rows are
                    routed to ab_compare instead)
  filter_result     dict: decision, reason, raw, effective, anomaly, … —
                    Android `LocationFilterResult{…}` or iOS filter-metrics
                    `key=value` lines
  detected_activity dict: type, confidence
  motion_activity   dict: st, walk, run, auto, cyc, conf, start, test
                    (iOS CMMotionActivity dump; field names as logged)
  intent            dict: act, dat, cmp   (Android Intent { … })
  config_dump       dict: {"data": dict | None, "truncated": bool} —
                    plist-style ObjC dumps on iOS, truncated JSON on Android
                    (complete top-level keys only; the whole block is NEVER
                    json.loads'd)
  http              dict: status, count, success, queued_before, synced,
                    pages, duration_ms, retry, busy, flush, url, error,
                    post_uuid  (merged across the record's HTTP lines)
  nserror           dict: code, domain, desc
  geofence          dict: action, identifier
  geofence_ids      list[str]: every geofence identifier the record carries,
                    from any record shape that prints one (see geofence_spans)
  ab_compare        list[dict]: label ("A"/"B") + location fields

Performance: every parser is gated on a cheap substring check before any
regex runs — annotate() executes on ~75k records for a big capture.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .model import Record

# ── shared helpers ───────────────────────────────────────────────────────────

_DUR_RE = re.compile(r"(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?$")


def _duration_ms(s: str) -> int | None:
    """'+10h25m6s54ms' / '1d23h40m16s428ms' → total milliseconds."""
    m = _DUR_RE.fullmatch(s.lstrip("+"))
    if not m or not any(m.groups()):
        return None
    d, h, mi, sec, ms = (int(g) if g else 0 for g in m.groups())
    return (((d * 24 + h) * 3600) + mi * 60 + sec) * 1000 + ms


def _num(s: str) -> Any:
    """Best-effort numeric conversion; returns the string unchanged on failure."""
    try:
        return int(s)
    except ValueError:
        try:
            return float(s)
        except ValueError:
            return s


# ── Android Location[…] ──────────────────────────────────────────────────────

_A_LOC_KV = re.compile(r"(\w+)=(-?\d+(?:\.\d+)?(?:[Ee]-?\d+)?)")
_A_LOC_ET = re.compile(r"et=(\+?\S+)")
_A_LOC_TIME = re.compile(r", time: (\d+)")
_A_KEYMAP = {"hAcc": "acc", "vel": "speed", "bear": "course",
             "vAcc": "vacc", "sAcc": "sacc", "bAcc": "bacc"}


def _parse_android_location_inner(inner: str) -> dict | None:
    parts = inner.split(None, 2)
    if len(parts) < 2:
        return None
    ll = parts[1].split(",")
    if len(ll) != 2:
        return None
    try:
        lat, lon = float(ll[0]), float(ll[1])
    except ValueError:
        return None
    loc: dict[str, Any] = {"provider": parts[0], "lat": lat, "lon": lon}
    rest = parts[2] if len(parts) > 2 else ""
    for k, v in _A_LOC_KV.findall(rest):
        loc[_A_KEYMAP.get(k, k)] = float(v) if ("." in v or "e" in v.lower()) else int(v)
    m = _A_LOC_ET.search(rest)
    if m:
        ms = _duration_ms(m.group(1))
        if ms is not None:
            loc["et"] = ms
    # trailing ' mock]' flag — token check keeps Bundle[{…}] innards out
    loc["mock"] = "mock" in rest.split()
    return loc


def _p_android_location(rec: Record, raw: str) -> None:
    locs: list[dict] = []
    idx = 0
    n = len(raw)
    while True:
        start = raw.find("Location[", idx)
        if start < 0:
            break
        # boundary: reject e.g. a preceding identifier char (LocationFilterResult
        # has no '[', but stay defensive)
        if start > 0 and (raw[start - 1].isalnum() or raw[start - 1] == "_"):
            idx = start + 9
            continue
        i = start + len("Location[")
        inner_start = i
        depth = 1
        while i < n and depth:
            c = raw[i]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
            i += 1
        inner = raw[inner_start: i - 1] if depth == 0 else raw[inner_start:]
        loc = _parse_android_location_inner(inner)
        if loc is not None:
            if depth == 0:
                m = _A_LOC_TIME.match(raw[i:])
                if m:
                    loc["time"] = int(m.group(1))
            locs.append(loc)
        idx = i
    _commit_locations(rec, locs)


# ── iOS 📍<+lat,+lon> pins ───────────────────────────────────────────────────

_IOS_PIN = re.compile(
    r"(?:(\d+):)?📍<([+-]?\d+(?:\.\d+)?),([+-]?\d+(?:\.\d+)?)>"
    r"(?:\s*\+/-\s*([\d.]+)m)?"
    r"(?:\s*\(speed\s+(-?[\d.]+)\s+mps\s*/\s*course\s+(-?[\d.]+)\))?"
    r"(?:\s*@\s*([^|\n]+?))?"
    r"(?:\s*\|\s*age:\s*(\d+)\s*ms)?\s*$"
)


def _pin_to_loc(m: re.Match) -> dict:
    loc: dict[str, Any] = {"lat": float(m.group(2)), "lon": float(m.group(3))}
    if m.group(1):
        loc["batch_index"] = int(m.group(1))
    if m.group(4):
        loc["acc"] = float(m.group(4))
    if m.group(5) is not None:
        v = float(m.group(5))
        loc["speed"] = None if v == -1.0 else v      # -1.00 = unknown sentinel
    if m.group(6) is not None:
        v = float(m.group(6))
        loc["course"] = None if v == -1.0 else v     # -1.00 = unknown sentinel
    if m.group(7):
        loc["time_text"] = m.group(7).strip()
    if m.group(8):
        loc["age_ms"] = int(m.group(8))
    return loc


def _p_ios_pins(rec: Record, raw: str) -> None:
    locs: list[dict] = []
    for line in raw.splitlines():
        if "📍<" not in line:
            continue
        stripped = line.lstrip()
        if stripped.startswith(("- A:", "- B:", "╟─ A:", "╟─ B:")):
            continue  # comparison rows belong to ab_compare
        m = _IOS_PIN.search(line)
        if m:
            locs.append(_pin_to_loc(m))
    _commit_locations(rec, locs)


def _commit_locations(rec: Record, locs: list[dict]) -> None:
    if not locs:
        return
    rec.structs["location"] = locs[0]
    if len(locs) > 1 or any("batch_index" in x for x in locs):
        rec.structs["locations"] = locs


# ── filter results ───────────────────────────────────────────────────────────

_A_FILTER_KEYMAP = {"acc(cur)": "acc_cur", "acc(prev)": "acc_prev"}
_UNIT_M = re.compile(r"^(-?\d+(?:\.\d+)?)m$")


def _p_android_filter(rec: Record, raw: str) -> None:
    start = raw.find("LocationFilterResult{")
    inner_start = start + len("LocationFilterResult{")
    end = raw.find("}", inner_start)
    inner = raw[inner_start:end] if end >= 0 else raw[inner_start:]
    out: dict[str, Any] = {}
    for pair in inner.split(", "):
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k = _A_FILTER_KEYMAP.get(k.strip(), k.strip())
        v = v.strip()
        if v.startswith("'") and v.endswith("'") and len(v) >= 2:
            out[k] = v[1:-1]
        elif v in ("true", "false"):
            out[k] = v == "true"
        else:
            out[k] = _num(v)
    if out:
        rec.structs["filter_result"] = out


def _p_ios_filter_metrics(rec: Record, raw: str) -> None:
    """`decision=Accepted reason=OK raw=264.6m effective=245.9m …` k=v lines."""
    if "filter_result" in rec.structs:
        return
    for line in raw.splitlines():
        pos = line.find("decision=")
        if pos < 0:
            continue
        out: dict[str, Any] = {}
        for k, v in re.findall(r"(\w+)=(\S+)", line[pos:]):
            um = _UNIT_M.match(v)
            out[k] = float(um.group(1)) if um else _num(v)
        if out:
            rec.structs["filter_result"] = out
        return


# ── DetectedActivity / CMMotionActivity ──────────────────────────────────────

_DETECTED = re.compile(r"DetectedActivity ?\[type=(\w+), confidence=(\d+)\]")


def _p_detected_activity(rec: Record, raw: str) -> None:
    m = _DETECTED.search(raw)
    if m:
        rec.structs["detected_activity"] = {"type": m.group(1),
                                            "confidence": int(m.group(2))}


_CMMA_FIELDS = re.compile(r"\b(st|walk|run|auto|cyc|conf):(\d+)")


def _p_motion_activity(rec: Record, raw: str) -> None:
    start = raw.find("<CMMotionActivity")
    end = raw.find(">", start)
    inner = raw[start:end] if end >= 0 else raw[start:]
    out: dict[str, Any] = {k: int(v) for k, v in _CMMA_FIELDS.findall(inner)}
    if not out:
        return
    sm = re.search(r"start:(.*?)(?= test:|$)", inner)
    if sm:
        out["start"] = sm.group(1).strip()
    tm = re.search(r"test:(\S*)", inner)
    if tm:
        out["test"] = tm.group(1)
    rec.structs["motion_activity"] = out


# ── Android Intent { act= dat= cmp= } ────────────────────────────────────────

_INTENT_FIELD = re.compile(r"\b(act|dat|cmp)=([^\s}]+)")


def _p_intent(rec: Record, raw: str) -> None:
    start = raw.find("Intent { ")
    brace = raw.find("{", start)
    i = brace + 1
    depth = 1
    n = len(raw)
    while i < n and depth:          # nested braces / Bundle[{…}] tolerated
        c = raw[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    inner = raw[brace + 1: i - 1] if depth == 0 else raw[brace + 1:]
    out = {k: v for k, v in _INTENT_FIELD.findall(inner)}
    if out:
        rec.structs["intent"] = out


# ── config dumps ─────────────────────────────────────────────────────────────

_JSON_TOPKEY = re.compile(r'^  "((?:[^"\\]|\\.)*)": (.*)$')
_JSON_TOPCLOSE = re.compile(r"^  [\]}],?$")


def _parse_android_config_json(lines: list[str]) -> tuple[dict, bool]:
    """Extract complete top-level keys from a (usually truncated) JSON dump.
    NEVER json.loads the whole block — only per-key fragments."""
    data: dict[str, Any] = {}
    truncated = True            # flips False only on a col-0 closing brace
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if line in ("}", "},"):
            truncated = False
            break
        m = _JSON_TOPKEY.match(line)
        if not m:
            break               # unexpected shape ⇒ truncation/garbage
        key, rest = m.group(1), m.group(2)
        frag = rest.rstrip(",")
        try:
            data[key] = json.loads(frag)
            i += 1
            continue
        except ValueError:
            pass
        if rest in ("{", "["):  # nested block — accumulate to its indent-2 close
            j = i + 1
            while j < n and not _JSON_TOPCLOSE.match(lines[j]):
                j += 1
            if j >= n:
                break           # nested block ran off the end
            frag = "\n".join([rest, *lines[i + 1: j], lines[j].rstrip(",")])
            try:
                data[key] = json.loads(frag)
            except ValueError:
                break
            i = j + 1
        else:
            break               # incomplete scalar (e.g. `"heartbeatEnabled":`)
    return data, truncated


# ObjC-description (plist-style) parser: key = value; arrays ( ); NSSet {( )}

def _plist_scalar(s: str) -> Any:
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        v = s[1:-1].replace('\\"', '"')
        if v == "<null>":
            return None
        return _num(v)          # the describer quotes NSNumbers like "-1"
    if s == "<null>":
        return None
    return _num(s)


def _plist_dict(lines: list[str], i: int) -> tuple[dict, int, bool]:
    d: dict[str, Any] = {}
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        i += 1
        if line.startswith("}"):        # } / }; / }, …
            return d, i, False
        if not line or "=" not in line:
            continue                    # tolerate stray rows
        key_s, val_s = line.split("=", 1)
        key = key_s.strip()
        if len(key) >= 2 and key.startswith('"') and key.endswith('"'):
            key = key[1:-1].replace('\\"', '"')
        val = val_s.strip()
        if val.endswith(";"):
            val = val[:-1].rstrip()
        if val == "{":
            sub, i, trunc = _plist_dict(lines, i)
            d[key] = sub
            if trunc:
                return d, i, True
        elif val == "(":
            arr, i, trunc = _plist_array(lines, i, close=")")
            d[key] = arr
            if trunc:
                return d, i, True
        elif val == "{(":
            arr, i, trunc = _plist_array(lines, i, close=")}")
            d[key] = arr                # NSSet → list
            if trunc:
                return d, i, True
        else:
            d[key] = _plist_scalar(val)
    return d, i, True                   # ran out of lines before the close


def _plist_array(lines: list[str], i: int, close: str) -> tuple[list, int, bool]:
    arr: list[Any] = []
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        i += 1
        if line.startswith(close):
            return arr, i, False
        if not line:
            continue
        if line == "{":
            sub, i, trunc = _plist_dict(lines, i)
            arr.append(sub)
            if trunc:
                return arr, i, True
        else:
            arr.append(_plist_scalar(line.rstrip(",").rstrip(";").strip()))
    return arr, i, True


def _dump_block(rec: Record) -> list[str] | None:
    """Body lines following a col-0 '{' opener (or the whole body for iOS
    bare-'{' records where the opener sits in the header slot)."""
    if rec.header_msg.strip() == "{":
        return rec.body
    for i, line in enumerate(rec.body):
        if line == "{":
            return rec.body[i + 1:]
    return None


def _p_config_dump(rec: Record, raw: str) -> None:
    if "HTTP ERROR:" in raw:
        return                          # that dict is the NSError payload
    block = _dump_block(rec)
    if block is None:
        return
    if rec.platform == "android":
        if not any(_JSON_TOPKEY.match(ln) for ln in block[:2]):
            return                      # not a JSON config dump
        data, truncated = _parse_android_config_json(block)
    else:
        data, _, truncated = _plist_dict(block, 0)
    if data:
        rec.structs["config_dump"] = {"data": data, "truncated": truncated}


# ── HTTP ─────────────────────────────────────────────────────────────────────

_HTTP_COUNT = re.compile(r"HTTP Service \(count: (\d+)\)")
_HTTP_RESPONSE = re.compile(r"Response: (\d+)\s*$", re.MULTILINE)
_HTTP_POST_UUID = re.compile(r"HTTP POST: ([0-9a-fA-F-]{8,})")
_HTTP_POST_STATUS = re.compile(
    r"flush=([0-9A-Fa-f-]+) post status=(\d+)(?: retry=(\d+))?(?: busy=(\d+))?")
_HTTP_FINISH = re.compile(
    r"success=(\d+) queued_before=(\d+) synced=(\d+) pages=(\d+) duration_ms=(\d+)")
_HTTP_ERROR = re.compile(r"HTTP ERROR: (\d+)\*?\s*(.*)$", re.MULTILINE)
_NSERROR_INLINE = re.compile(r'Error Domain=(\S+) Code=(-?\d+)(?: \\?"(.*?)\\?")?')
_NSERROR_USERINFO_DESC = re.compile(r"UserInfo=\{NSLocalizedDescription=([^}]*)\}")


def _http(rec: Record) -> dict:
    return rec.structs.setdefault("http", {})


def _p_http_count(rec: Record, raw: str) -> None:
    m = _HTTP_COUNT.search(raw)
    if m:
        _http(rec)["count"] = int(m.group(1))


def _p_http_response(rec: Record, raw: str) -> None:
    m = _HTTP_RESPONSE.search(raw)
    if m:
        _http(rec)["status"] = int(m.group(1))


def _p_http_post_uuid(rec: Record, raw: str) -> None:
    m = _HTTP_POST_UUID.search(raw)
    if m:
        _http(rec)["post_uuid"] = m.group(1)


def _p_http_post_status(rec: Record, raw: str) -> None:
    m = _HTTP_POST_STATUS.search(raw)
    if not m:
        return
    h = _http(rec)
    h["flush"] = m.group(1)
    h["status"] = int(m.group(2))
    if m.group(3) is not None:
        h["retry"] = int(m.group(3))
    if m.group(4) is not None:
        h["busy"] = int(m.group(4))


def _p_http_finish(rec: Record, raw: str) -> None:
    m = _HTTP_FINISH.search(raw)
    if not m:
        return
    h = _http(rec)
    h["success"] = bool(int(m.group(1)))
    h["queued_before"] = int(m.group(2))
    h["synced"] = int(m.group(3))
    h["pages"] = int(m.group(4))
    h["duration_ms"] = int(m.group(5))


def _p_http_error(rec: Record, raw: str) -> None:
    """The 3-part HTTP-error record: ⚠ status-0 header + lone '*' + NSError dict."""
    m = _HTTP_ERROR.search(raw)
    if m:
        h = _http(rec)
        h["status"] = int(m.group(1))
        if m.group(2):
            h["error"] = m.group(2).strip()
    block = _dump_block(rec)
    if block is None:
        return
    d, _, _ = _plist_dict(block, 0)
    if not d:
        return
    err: dict[str, Any] = {}
    desc = d.get("NSLocalizedDescription")
    if desc is not None:
        err["desc"] = desc
    underlying = d.get("NSUnderlyingError")
    if isinstance(underlying, str):
        um = _NSERROR_INLINE.search(underlying)
        if um:
            err["domain"] = um.group(1)
            err["code"] = int(um.group(2))
    url = d.get("NSErrorFailingURLKey") or d.get("NSErrorFailingURLStringKey")
    if url:
        _http(rec)["url"] = url
    if err:
        rec.structs["nserror"] = err


def _p_nserror_inline(rec: Record, raw: str) -> None:
    if "nserror" in rec.structs:
        return                          # the dict form already filled it
    m = _NSERROR_INLINE.search(raw)
    if not m:
        return
    desc = m.group(3)
    if desc in ("(null)", ""):
        desc = None
    um = _NSERROR_USERINFO_DESC.search(raw)
    if um:
        desc = um.group(1).strip()
    rec.structs["nserror"] = {"domain": m.group(1), "code": int(m.group(2)),
                              "desc": desc}


# ── geofence action/identifier ───────────────────────────────────────────────

_GEOFENCE_ACTION = re.compile(r"📢\s*(\w+) Geofence: (.+?)\s*$", re.MULTILINE)
_GEOFENCE_EVENT = re.compile(r"Geofencing Event: (\w+)")
_BANNER_ROW = re.compile(r"^╟─\s*(.+?)\s*$")


def _p_geofence(rec: Record, raw: str) -> None:
    m = _GEOFENCE_ACTION.search(raw)
    if m:
        rec.structs["geofence"] = {"action": m.group(1), "identifier": m.group(2)}
        return
    m = _GEOFENCE_EVENT.search(raw)
    if not m:
        return
    gf: dict[str, Any] = {"action": m.group(1)}
    # identifier = first plain ╟─ row after the banner title (no k=v, no 📍)
    for line in raw[m.end():].splitlines():
        rm = _BANNER_ROW.match(line)
        if not rm:
            continue
        candidate = rm.group(1)
        if "=" in candidate or candidate.startswith(("📍", "A:", "B:")):
            continue
        gf["identifier"] = candidate
        break
    rec.structs["geofence"] = gf


# ── geofence identifiers, wherever a record shape puts one ───────────────────
#
# (WO-228) A geofence is named by the app's developer, often after a place or a
# person, so the digest aliases every identifier. One is taken only from where
# a known record shape puts it, never guessed from free text: the shapes below
# are the SDK's log lines that print one, on both platforms, across the
# releases the vocabulary covers.
#
# `structs["geofence"]` above stays what it was, a transition with its action:
# the transition counts and the map's geofence layer read it.

_EOL = r"(?P<id>[^\n]+?)[ \t\r]*$"
_ICON_GAP = r"[ \t\uFE0E\uFE0F]*+"          # variation selector, the logger's spaces
_DAO_BODY = r"\[GeofenceDAO[^\]\n]*\][^\n]*\n[ \t]*"
_IOS_TAG_END = r"\](?:_block_invoke(?:_?\d+)?)? "
_ACTION = r"(?:ENTER|EXIT|DWELL)"


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.MULTILINE)


# (literal every match contains, pattern). The group is `id` for one identifier
# as logged, `plist` for one inside an ObjC dump (quoted and escaped there),
# `list` / `map` for a Java collection of them. Where two shapes claim the same
# text, the one listed first wins.
_GF_SHAPES: tuple[tuple[str, re.Pattern], ...] = (
    # ── Android: the geofence table ──────────────────────────────────────────
    (" geofence: ", _rx(r"(?:UPSERT|INSERT|Destroyed) geofence: " + _EOL)),
    # one bare check mark per geofence of a batch insert
    ("✅", _rx(_DAO_BODY + "✅" + _ICON_GAP
               + r"(?!(?:UPSERT|INSERT|Destroyed) geofence: |Destroyed \d+ geofence\(s\))"
               + _EOL)),
    ("failed to find ", _rx(_DAO_BODY + "⚠" + _ICON_GAP + "failed to find " + _EOL)),
    ("FAIL ", _rx(_DAO_BODY + "‼" + _ICON_GAP + "FAIL " + _EOL)),
    ("geofence failed for '", _rx(r"INSERT geofence failed for '(?P<id>[^\n]*?)' \(id <= 0\)")),
    ("inserting geofence '", _rx(r"ERROR inserting geofence '(?P<id>[^\n]*?)': ")),
    ("Failed to find geofence '", _rx(r"Failed to find geofence '(?P<id>[^\n]*)'[ \t\r]*$")),
    ("Destroy geofence failed for '", _rx(r"Destroy geofence failed for '(?P<id>[^\n]*?)': ")),
    ("SQLITE ERROR find(", _rx(r"SQLITE ERROR find\((?P<id>[^\n]*?)\): ")),
    ("Updated geofence state ", _rx(r"Updated geofence state (?P<id>[^\n]+?) \(entry_state=")),
    ("update geofence state for ", _rx(r"Failed to update geofence state for " + _EOL)),
    ("updating geofence state for ",
     _rx(r"SQLITE ERROR updating geofence state for (?P<id>[^\n]+?): ")),
    # ── Android: transitions ─────────────────────────────────────────────────
    ("Failed to find Geofence: ", _rx(r"Failed to find Geofence: " + _EOL)),
    ("geofence record in database: ",
     _rx(r"Failed to find geofence record in database: " + _EOL)),
    ("null triggeringLocation",
     _rx(r"Geofence transition with null triggeringLocation <IGNORED>: " + _EOL)),
    ("PENDING_EXIT", _rx(r"Normalizing stale PENDING_EXIT -> OUTSIDE id=(?P<id>[^\n]+?) ageS=")),
    ("\n╟─ id=", _rx(
        r"║ (?:Ignoring duplicate geofence ENTER|Ignoring spurious geofence EXIT"
        r"|Geofence transit with missed ENTER|Deferring geofence transition"
        r"|Ignoring deferred geofence transition|Synthesizing missed-ENTER transit)"
        r"[^\n]*\n╠═+\n╟─ id=" + _EOL)),
    ("Trigger vs ",
     _rx(r"║ Trigger vs (?:Geofence center|last location|current location): " + _EOL)),
    # ── Android: the monitored set ───────────────────────────────────────────
    ("monitored-polygon '",
     _rx(r"Expected to find a monitored-polygon '(?P<id>[^\n]*?)' in the database")),
    ("Persist monitored geofences: ",
     _rx(r"Persist monitored geofences: \[(?P<list>[^\n]*)\][ \t\r]*$")),
    ("Persist monitored polygons: ",
     _rx(r"Persist monitored polygons: \{(?P<map>[^\n]*)\}[ \t\r]*$")),
    ("re-created geofence(s) ",
     _rx(r"Failed to deregister re-created geofence\(s\) \[(?P<list>[^\n]*?)\]: ")),
    ("--> ", _rx(r"\[TSGeofence(?:\$[^\]\s]*)? [^\]\n]*\] --> (?P<id>[^\n]+?): [\d.eE+-]+%")),
    # ── both: a polygon's containing geofence ────────────────────────────────
    ("containing geofence of ",
     _rx(_ACTION + r" containing geofence of [Pp]olygon: " + _EOL)),
    # ── iOS ──────────────────────────────────────────────────────────────────
    ("Geofence: ", _rx(r"📢\s*\w+ Geofence: " + _EOL)),
    # the whole message is the identifier
    ("Region:]", _rx(r"-\[TSGeofenceManager locationManager:did(?:Enter|Exit)Region:"
                     + _IOS_TAG_END + _EOL)),
    ("stopMonitoringGeofences",
     _rx(r"-\[TSGeofenceManager stopMonitoringGeofences:?" + _IOS_TAG_END + _EOL)),
    ("-[TSGeofenceDAO ", _rx(r"-\[TSGeofenceDAO (?:doInsert:geofence:|destroy:)" + _IOS_TAG_END
                             + r"(?!\w+: Error (?:creating|destroying) geofence)" + _EOL)),
    ("Updated state for ", _rx(r"Updated state for (?P<id>[^\n]+?) \(entry_state=")),
    ("Error updating state for ", _rx(r"Error updating state for (?P<id>[^\n]+?): code\(")),
    ("monitoringDidFailForRegion ",
     _rx(r"\] monitoringDidFailForRegion (?P<id>[^\n]+?): Error Domain=")),
    ("monitoringDidFailForRegion ", _rx(r"\] monitoringDidFailForRegion (?P<id>[^\n]+?): ")),
    ("monitoredGeofences: ",
     _rx(r"Failed to find a TSGeofence from monitoredGeofences: " + _EOL)),
    (" ignored: the stored config",
     _rx(r"\] " + _ACTION + r" (?P<id>[^\n]+?) ignored: the stored config could not be")),
    (" while tracking is off",
     _rx(r"\] " + _ACTION + r" (?P<id>[^\n]+?) while tracking is off: stop monitoring it")),
    ("trigger location for action ",
     _rx(r"Failed to fetch trigger location for action \w+: " + _EOL)),
    ("DWELL cancelled: ", _rx(r"Geofence DWELL cancelled: " + _EOL)),
    # the trigger-location request: its dump (the identifier follows `extras`,
    # which may nest), then its label on every line about it
    ("geofenceEvent = ", _rx(
        r"geofenceEvent =\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*?\bidentifier = "
        r"(?:\"(?P<plist>[^\n]*)\"|(?P<id>[^\n\"]+?));[ \t\r]*$")),
    ("TSGeofenceTransition:",
     _rx(r"label = \"TSGeofenceTransition:" + _ACTION + r":(?P<plist>[^\n]*)\";[ \t\r]*$")),
    ("TSGeofenceTransition:", _rx(
        r"TSGeofenceTransition:" + _ACTION + r":(?P<id>[^\n]+?)"
        r"(?=\] |\][ \t\r]*$| satisfied from lastLocation|[ \t\r]*$)")),
    # Apple's description of a region
    ("identifier:'TSGeofenceManager:",
     _rx(r"\(identifier:'TSGeofenceManager:(?P<id>[^\n]*?)', center:<")),
)

# Four Android lines name a geofence with little around the identifier but an
# icon, so only their tag says what they are, and a tag is often no help: many
# captures carry a logging helper's on every record, and a minified build
# carries `[m a]`. Read without the tag, such a line is probably a geofence
# and possibly an app's own `logger.ok("ready")`. So an identifier found this
# way is aliased where it stands and nowhere else: `ready` is not then
# rewritten through the rest of the capture.
_OK_NOT_AN_IDENTIFIER = (          # every other line the SDK opens with ✅
    r"(?:UPSERT|INSERT) geofence: |Destroyed |Resetting geofences|event: |INSERT: |💾"
    r"|UNLOCKED|DESTROY: |DELETED: |Locked \d+ records|Migrate |Closed database"
    r"|Location settings resolution: |LocationAuthorization: |Uncaught Exception: "
    r"|[^\n]*: connected \(version code:"
)
# a header under any tag but the app's own logger's, then the message's line
_ANY_SDK_TAG = r"^[^\n]*\[(?!TSLog |Logger )[^\]\n]*\][ \t]*\n[ \t]*"
_GF_UNSURE_SHAPES: tuple[tuple[str, re.Pattern], ...] = (
    ("✅", _rx(_ANY_SDK_TAG + "✅" + _ICON_GAP + "(?!" + _OK_NOT_AN_IDENTIFIER + ")"
               + r"(?P<id>[^\n]+?)\s*\Z")),
    ("failed to find ", _rx(_ANY_SDK_TAG + "⚠" + _ICON_GAP + "failed to find "
                            + r"(?P<id>[^\n]+?)\s*\Z")),
    ("FAIL ", _rx(_ANY_SDK_TAG + "‼" + _ICON_GAP + r"FAIL (?P<id>[^\n]+?)\s*\Z")),
    ("--> ", _rx(r"\] --> (?P<id>[^\n]+?): [\d.eE+-]+%\s*\Z")),
)

# Banners whose every row is an identifier.
_GF_EVENT_TITLE = _rx(r"║ Geofencing Event: [^\n]*$")
_GF_MONITORING_TITLE = _rx(r"║ TSGeofenceManager monitoring \d+/\d+[^\n]*$")
_BANNER_LINE = _rx(r"^(?P<kind>╟─|╚|╔)[ \t]*(?P<row>[^\n]*?)[ \t\r]*$")
_MONITORING_ICON = re.compile(r"(?:🟢|🎾|🔴)[\uFE0E\uFE0F]?[ \t]*")
_PLIST_ESCAPE = re.compile(r"\\U([0-9a-fA-F]{4})|\\(.)")

# Nothing below runs on text that holds none of these.
_GF_GATE = re.compile(
    r"eofenc|Trigger vs |PENDING_EXIT|monitored-polygon|✅|failed to find |FAIL |--> ")


def _plist_unescape(s: str) -> str:
    r"""An ObjC dump writes é as \U00e9 and a quote as \"."""
    return _PLIST_ESCAPE.sub(
        lambda m: chr(int(m.group(1), 16)) if m.group(1) else m.group(2), s)


def _banner_rows(text: str, pos: int):
    """Span of each `╟─` row's content from `pos` to the banner's foot."""
    for m in _BANNER_LINE.finditer(text, pos):
        if m.group("kind") != "╟─":
            return
        yield m.span("row")


def _collection_spans(text: str, start: int, end: int, is_map: bool):
    """Elements of a Java `[a, b]` or `{a=true, b=false}`, as logged."""
    pos = start
    for part in text[start:end].split(", "):
        stop = pos + len(part)
        if is_map:
            stop = pos + len(part.rsplit("=", 1)[0])
        if stop > pos:
            yield pos, stop
        pos += len(part) + 2


def geofence_spans(text: str) -> list[tuple[int, int, str, bool]]:
    """Where a known record shape places a geofence identifier in `text`:
    `(start, end, identifier, sure)`, in order, none overlapping.

    The text may be one record or a piece of one. `sure` is False for a line
    that only its tag could tell from an app's own (see _GF_UNSURE_SHAPES). An
    identifier that no shape places, such as one an app wrote into its own log
    line, is not found here.
    """
    if not _GF_GATE.search(text):
        return []
    found: list[tuple[int, int, str, bool]] = []
    for shapes, sure in ((_GF_SHAPES, True), (_GF_UNSURE_SHAPES, False)):
        for literal, rx in shapes:
            if literal not in text:
                continue
            for m in rx.finditer(text):
                groups = m.groupdict()
                if groups.get("id") is not None:
                    found.append((*m.span("id"), m.group("id"), sure))
                elif groups.get("plist") is not None:
                    found.append((*m.span("plist"), _plist_unescape(m.group("plist")), sure))
                else:
                    name = "map" if "map" in groups else "list"
                    for s, e in _collection_spans(text, *m.span(name), is_map=name == "map"):
                        found.append((s, e, text[s:e], sure))
    for m in _GF_EVENT_TITLE.finditer(text):
        for s, e in _banner_rows(text, m.end()):
            row = text[s:e]
            # rows that are not an identifier: a location, and the polygon rows
            # the shape above reads
            if not row or row.startswith(("📍", "A: ", "B: ")) \
                    or " containing geofence of Polygon: " in row:
                continue
            found.append((s, e, row, True))
    for m in _GF_MONITORING_TITLE.finditer(text):
        for s, e in _banner_rows(text, m.end()):
            icon = _MONITORING_ICON.match(text, s, e)
            if icon and icon.end() < e:
                found.append((icon.end(), e, text[icon.end():e], True))

    spans: list[tuple[int, int, str, bool]] = []
    # sorted() is stable: of two spans at one offset, the earlier shape's stays
    for span in sorted(found, key=lambda x: x[0]):
        if not spans or span[0] >= spans[-1][1]:
            spans.append(span)
    return spans


def _p_geofence_ids(rec: Record, raw: str) -> None:
    ids = list(dict.fromkeys(
        identifier for _s, _e, identifier, sure in geofence_spans(raw) if sure))
    if ids:
        rec.structs["geofence_ids"] = ids


# ── A/B comparison rows ──────────────────────────────────────────────────────

_AB_ROW = re.compile(r"^(?:- |╟─\s*)([AB]): (.*)$")
_AB_ANDROID = re.compile(
    r"^(-?[\d.]+),(-?[\d.]+) acc=([\d.]+) age=(\d+)ms provider=(\S+)")


def _p_ab_compare(rec: Record, raw: str) -> None:
    rows: list[dict] = []
    for line in raw.splitlines():
        m = _AB_ROW.match(line)
        if not m:
            continue
        label, payload = m.group(1), m.group(2)
        entry: dict[str, Any] = {"label": label}
        pm = _IOS_PIN.search(payload)
        if pm:
            entry.update(_pin_to_loc(pm))
        else:
            am = _AB_ANDROID.match(payload)
            if am:
                entry.update(lat=float(am.group(1)), lon=float(am.group(2)),
                             acc=float(am.group(3)), age_ms=int(am.group(4)),
                             provider=am.group(5))
            else:
                entry["raw"] = payload
        rows.append(entry)
    if rows:
        rec.structs["ab_compare"] = rows


# ── dispatcher ───────────────────────────────────────────────────────────────

def _try(fn, rec: Record, raw: str) -> None:
    try:
        fn(rec, raw)
    except Exception:
        pass                            # mini-parsers NEVER raise


def annotate(rec: Record) -> None:
    """Fill rec.structs from rec.raw. Never mutates raw/body; never raises."""
    raw = rec.raw
    # locations
    if "Location[" in raw:
        _try(_p_android_location, rec, raw)
    if "📍<" in raw:
        _try(_p_ios_pins, rec, raw)
    # filter results
    if "LocationFilterResult{" in raw:
        _try(_p_android_filter, rec, raw)
    elif "decision=" in raw:
        _try(_p_ios_filter_metrics, rec, raw)
    # activity
    if "DetectedActivity" in raw:
        _try(_p_detected_activity, rec, raw)
    if "<CMMotionActivity" in raw:
        _try(_p_motion_activity, rec, raw)
    # intent
    if "Intent { " in raw:
        _try(_p_intent, rec, raw)
    # http (order: the 3-part error first so nserror wins the dict)
    if "HTTP ERROR:" in raw:
        _try(_p_http_error, rec, raw)
    if "HTTP Service (count:" in raw:
        _try(_p_http_count, rec, raw)
    if "Response: " in raw:
        _try(_p_http_response, rec, raw)
    if "HTTP POST: " in raw:
        _try(_p_http_post_uuid, rec, raw)
    if " post status=" in raw:
        _try(_p_http_post_status, rec, raw)
    if "queued_before=" in raw:
        _try(_p_http_finish, rec, raw)
    # nserror (inline form)
    if "Error Domain=" in raw:
        _try(_p_nserror_inline, rec, raw)
    # geofence
    if ("📢" in raw and "Geofence: " in raw) or "Geofencing Event: " in raw:
        _try(_p_geofence, rec, raw)
    _try(_p_geofence_ids, rec, raw)         # gates itself
    # A/B comparison rows
    if "- A: " in raw or "- B: " in raw or "╟─ A: " in raw:
        _try(_p_ab_compare, rec, raw)
    # config / plist dumps (needs body-line access, cheap gate on col-0 '{')
    if "\n{" in raw or rec.header_msg.strip() == "{":
        _try(_p_config_dump, rec, raw)
