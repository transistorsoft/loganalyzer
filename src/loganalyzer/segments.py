"""Stage 1.5 — banner/launch pre-pass: split records into process lifetimes
and assign a per-segment SDK version. Launch-scoped counters (startId, gate
epochs) reset at these boundaries.
"""
from __future__ import annotations

import re

from .model import ANDROID, IOS, Record, Segment

# Android boot banner: "║ TSLocationManager version: 4.2.1 (4063)"
_ANDROID_VERSION = re.compile(r"TSLocationManager version:\s*([\d.]+)")
# iOS init banner: "║ TSLocationManager (build 388)" — build number only;
# marketing version resolves via vocabulary/ios-builds.yaml.
_IOS_BUILD = re.compile(r"TSLocationManager \(build (\d+)\)")
_IOS_HEADLESS = re.compile(r"Booted in background|didLaunchInBackground=1")

# A launch logs a preamble before its banner: iOS wires up TSConfig, TSEventBus and
# TSLocationAuthorization first (26-38 lines), Android logs onCreate and its load
# timings (3-5). Those lines belong to the launch the banner announces. Measured,
# they land within 150 ms of the banner, and the previous process's last line is
# at least ~1 s earlier.
LAUNCH_PREAMBLE_S = 0.5
LAUNCH_PREAMBLE_MAX = 64


def split_segments(records: list[Record], build_map: dict[str, str] | None = None) -> list[Segment]:
    build_map = build_map or {}
    segments: list[Segment] = []

    def open_segment(first_seq: int) -> Segment:
        seg = Segment(index=len(segments), first_seq=first_seq, last_seq=first_seq, version=None)
        segments.append(seg)
        return seg

    cur: Segment | None = None
    banner_i = -1               # the current segment's banner: a preamble never reaches back past it
    for i, rec in enumerate(records):
        banner_version = None
        source = ""
        if rec.platform == ANDROID:
            m = _ANDROID_VERSION.search(rec.raw)
            if m:
                banner_version, source = m.group(1), "banner"
        else:
            m = _IOS_BUILD.search(rec.raw)
            if m:
                build = m.group(1)
                banner_version = build_map.get(build, f"build {build}")
                source = "build-map" if build in build_map else "banner"

        if banner_version is not None:
            start = i
            while (start > banner_i + 1 and i - start < LAUNCH_PREAMBLE_MAX
                   and rec.ts is not None and records[start - 1].ts is not None
                   and 0 <= (rec.ts - records[start - 1].ts).total_seconds() <= LAUNCH_PREAMBLE_S):
                start -= 1
            # A version banner marks a fresh process launch, which begins at its
            # preamble: open a new segment there unless the preamble is the whole
            # of a version-less segment (a capture that opens with this launch).
            # A capture that opens mid-session keeps those older records apart.
            if cur is None or cur.version is not None or records[start].seq > cur.first_seq:
                if cur is not None:
                    cur.last_seq = records[start - 1].seq
                cur = open_segment(records[start].seq)
                for r in records[start:i]:
                    r.segment = cur.index
            cur.version, cur.version_source = banner_version, source
            banner_i = i

        if cur is None:
            cur = open_segment(rec.seq)
            cur.version_source = "unknown"
        cur.last_seq = rec.seq
        rec.segment = cur.index

        if rec.platform == IOS and _IOS_HEADLESS.search(rec.raw):
            cur.launched_headless = True
    return segments
