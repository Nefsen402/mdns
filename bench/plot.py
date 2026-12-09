#!/usr/bin/env python3
"""Draw what `bench.py --singleton` measured as the chart in the README.

    plot.py [-o OUT.svg] [RESULTS.jsonl]

RESULTS is the lines of JSON that bench.py prints, one for each step of one
daemon as it grows (standard input if none is given); OUT is docs/benchmark.svg
if none is given. bench.py calls this itself at the end of a --singleton run.

Five panels, against the devices held: the memory, the memory for each, the CPU
spent taking them in, the CPU for each added, and how long one more takes to be
reflected. Each starts at zero, and its colours follow the light or dark of
whatever shows it, so the image has no background of its own.
"""
import json
import os
import sys

W, L, R = 760, 60, 116
PW = W - L - R
TOP, PH, GAP = 4, 84, 52

# Every panel: the title and the unit it is drawn in, and what of a step it is. `origin` is the
# value at no devices; `key2` a second line.
PANELS = [
    dict(title="Total memory", unit="MiB", key=lambda r: r["anon_kb"] / 1024, origin=lambda rows: rows[0]["anon_kb_idle"] / 1024, fmt="{:.1f}"),
    dict(title="Memory per device", unit="bytes", key=lambda r: r["per_device_b"], fmt="{:.0f}", first=True),
    dict(title="Total CPU time", unit="ms", key=lambda r: r["cpu_total_ms"], origin=lambda rows: 0, fmt="{:.0f}"),
    dict(title="CPU time per device", unit="µs", key=lambda r: r["cpu_us_per_device"], fmt="{:.0f}", peak=True),
    dict(title="Reflection latency", unit="µs", key=lambda r: r["latency_median_us"], key2=lambda r: r["latency_p90_us"], fmt="{:.0f}"),
]

STYLE = """\
    .grid { stroke: #e1e0d9; stroke-width: 1; }
    .axis { stroke: #c3c2b7; stroke-width: 1; }
    .ink { fill: #0b0b0b; font: 600 14px system-ui, -apple-system, "Segoe UI", sans-serif; }
    .sub { fill: #52514e; font: 13px system-ui, -apple-system, "Segoe UI", sans-serif; }
    .tick { fill: #898781; font: 12px system-ui, -apple-system, "Segoe UI", sans-serif; }
    .dot { stroke: none; }
    .s1 { stroke: #2a78d6; } .f1 { fill: #2a78d6; }
    .s2 { stroke: #eb6834; } .f2 { fill: #eb6834; }
    .line { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
    @media (prefers-color-scheme: dark) {
      .grid { stroke: #2c2c2a; }
      .axis { stroke: #383835; }
      .ink { fill: #f0efec; }
      .sub { fill: #c3c2b7; }
      .s1 { stroke: #3987e5; } .f1 { fill: #3987e5; }
      .s2 { stroke: #d95926; } .f2 { fill: #d95926; }
    }
"""


def steps(rows):
    """The steps there are results for: those with all that is drawn, in the order they grew."""
    need = ("n", "anon_kb", "anon_kb_idle", "per_device_b", "cpu_ms", "cpu_us_per_device", "latency_median_us", "latency_p90_us")
    return [r for r in rows if all(r.get(k) is not None for k in need)]


def axis(top):
    """Where the ticks of a value axis that reaches `top` are, and how high it goes: a round
    step, no more than four of them, and some room above the largest."""
    for step in (m * 10.0 ** k for k in range(-2, 12) for m in (1, 2, 2.5, 5)):
        high = -(-top * 1.08 // step) * step
        if high / step <= 4:
            return high, [step * i for i in range(round(high / step) + 1)]
    raise ValueError(top)


def across(last):
    """The ticks of the axis of devices, in the sizes the steps are likely to be in."""
    step = 256
    while last / step > 4:
        step *= 2
    return list(range(0, last + 1, step))


def describe(rows):
    first, last = rows[0], rows[-1]
    later = rows[3:] or rows
    each_device = [r["per_device_b"] for r in later]
    each = rows[1]["n"] - rows[0]["n"]
    return (
        f"One daemon grown to {last['n']} devices in steps of {each}, measured at each step. "
        f"It holds {last['anon_kb'] / 1024:.1f} MiB at {last['n']} devices and has spent {sum(r['cpu_ms'] for r in rows):.0f} ms of CPU taking them in. "
        f"Memory per device is {first['per_device_b']:.0f} bytes at {first['n']} devices, with the fixed cost of the first ones in it, "
        f"and between {min(each_device):.0f} and {max(each_device):.0f} bytes from {later[0]['n']} devices on. "
        f"CPU to take in each added device stays between {min(r['cpu_us_per_device'] for r in rows):.0f} and {max(r['cpu_us_per_device'] for r in rows):.0f} microseconds. "
        f"The median time for one more device to be reflected stays between {min(r['latency_median_us'] for r in rows):.0f} and {max(r['latency_median_us'] for r in rows):.0f} microseconds."
    )


def chart(rows):
    """The SVG for `rows`, the results of a run."""
    rows = steps(rows)
    if len(rows) < 2:
        raise ValueError("a chart needs two steps at least")
    spent = 0
    for r in rows:
        spent += r["cpu_ms"]
        r["cpu_total_ms"] = spent
    xmax = rows[-1]["n"]
    X = lambda n: L + PW * n / xmax
    H = TOP + len(PANELS) * (PH + GAP) + 8
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title desc">',
        '  <title id="title">What the daemon costs as it holds more devices</title>',
        f'  <desc id="desc">{describe(rows)}</desc>',
        "  <style>",
        STYLE.rstrip("\n"),
        "  </style>",
    ]
    for i, p in enumerate(PANELS):
        y0 = TOP + i * (PH + GAP) + 24
        keys = [p["key"]] + ([p["key2"]] if "key2" in p else [])
        origin = p["origin"](rows) if "origin" in p else None
        high, ticks = axis(max(k(r) for k in keys for r in rows))
        Y = lambda v: y0 + PH * (1 - v / high)
        fmt = p["fmt"].format
        out.append(f'  <text class="ink" x="{L}" y="{y0 - 12}">{p["title"]}, {p["unit"]}</text>')
        for t in ticks:
            out.append(f'  <line class="grid" x1="{L}" x2="{W - R}" y1="{Y(t):.1f}" y2="{Y(t):.1f}"/>')
            out.append(f'  <text class="tick" x="{L - 8}" y="{Y(t) + 4:.1f}" text-anchor="end">{t:g}</text>')
        for n in across(xmax):
            out.append(f'  <line class="grid" x1="{X(n):.1f}" x2="{X(n):.1f}" y1="{y0}" y2="{y0 + PH}"/>')
            out.append(f'  <text class="tick" x="{X(n):.1f}" y="{y0 + PH + 18}" text-anchor="middle">{n}</text>')
        out.append(f'  <line class="axis" x1="{L}" x2="{W - R}" y1="{y0 + PH}" y2="{y0 + PH}"/>')
        if i == len(PANELS) - 1:
            out.append(f'  <text class="tick" x="{W - R + 30}" y="{y0 + PH + 18}">devices</text>')
        for c, key in enumerate(keys, 1):
            pts = ([(X(0), Y(origin))] if origin is not None and c == 1 else []) + [(X(r["n"]), Y(key(r))) for r in rows]
            out.append('  <polyline class="line s%d" points="%s"/>' % (c, " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)))
            # Dots touch where there are this many: the line, and a dot where it ends.
            for x, y in (pts if len(pts) <= 24 else pts[-1:]):
                out.append(f'  <circle class="dot f{c}" cx="{x:.1f}" cy="{y:.1f}" r="4"/>')
        # Direct labels: the end of each series, and the first of one, and the largest of one.
        last = rows[-1]
        if "key2" in p:
            for key, name, dy in ((p["key2"], "p90", -4), (p["key"], "median", 12)):
                out.append(f'  <text class="sub" x="{X(last["n"]) + 10:.1f}" y="{Y(key(last)) + dy:.1f}">{name} {fmt(key(last))}</text>')
            lx = W - R - 100
            out.append(f'  <circle class="f1" cx="{lx}" cy="{y0 - 17}" r="4"/><text class="sub" x="{lx + 9}" y="{y0 - 12}">median</text>')
            out.append(f'  <circle class="f2" cx="{lx + 70}" cy="{y0 - 17}" r="4"/><text class="sub" x="{lx + 79}" y="{y0 - 12}">p90</text>')
            continue
        out.append(f'  <text class="sub" x="{X(last["n"]) + 10:.1f}" y="{Y(p["key"](last)) + 4:.1f}">{fmt(p["key"](last))}</text>')
        if p.get("first"):
            out.append(f'  <text class="sub" x="{X(rows[0]["n"]) + 14:.1f}" y="{Y(p["key"](rows[0])) - 10:.1f}">{fmt(p["key"](rows[0]))}</text>')
        if p.get("peak"):
            top = max(rows, key=p["key"])
            if top is not last:
                out.append(f'  <text class="sub" x="{X(top["n"]):.1f}" y="{Y(p["key"](top)) - 10:.1f}" text-anchor="middle">{fmt(p["key"](top))}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write(rows, path):
    """Write the chart of `rows` to `path`."""
    svg = chart(rows)
    with open(path, "w") as f:
        f.write(svg)


def main():
    args = sys.argv[1:]
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "benchmark.svg")
    if "-o" in args:
        at = args.index("-o")
        out = args[at + 1]
        del args[at:at + 2]
    lines = open(args[0]) if args else sys.stdin
    write([json.loads(line) for line in lines if line.startswith("{")], out)


if __name__ == "__main__":
    main()
