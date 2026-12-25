#!/usr/bin/env python3
"""Parse NDJSON progress and result lines emitted by `wirepulse --ndjson --stream`.

Reads NDJSON lines from stdin so it works both live and offline against saved captures:
  wirepulse run --size 25 --ndjson --stream | python3 examples/ndjson_stream_parse.py
"""
import json
import sys


def main() -> int:
    steps = 0
    final_result = None
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        event = json.loads(line)
        kind = event.get("event")
        if kind == "http_step":
            steps += 1
            phase = event.get("phase", "unknown")
            status = event.get("http_status")
            ms = event.get("duration_ms", 0.0)
            print(f"[step {steps}] phase={phase} status={status} duration_ms={ms:.1f}")
        elif kind == "progress":
            phase = event.get("phase", "unknown")
            pct = float(event.get("progress", 0.0)) * 100.0
            print(f"[progress] phase={phase} pct={pct:.0f}%")
        elif kind == "result":
            final_result = event
        elif kind == "cancelled":
            print(f"cancelled (exit_code={event.get('exit_code')})", file=sys.stderr)
            return int(event.get("exit_code") or 130)

    if final_result is None:
        print("no final result event received", file=sys.stderr)
        return 2

    if "results" in final_result:
        ok_count = sum(1 for item in final_result["results"] if item.get("transport_ok"))
        total = len(final_result["results"])
        print(f"probe summary: {ok_count}/{total} reachable ({steps} http_step events)")
    else:
        down = final_result.get("download_mbps", 0.0)
        up = final_result.get("upload_mbps", 0.0)
        ping = final_result.get("ping_ms", 0.0)
        print(f"speed summary: down={down:.2f} Mbps up={up:.2f} Mbps ping={ping:.1f} ms ({steps} http_step events)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
