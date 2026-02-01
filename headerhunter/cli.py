from __future__ import annotations

import argparse
import json
import sys

from .core import triage


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="headerhunter",
        description="Fast HTTP security header and CORS triage (non-exploit).",
    )
    p.add_argument("--urls", required=True, help="File with URLs (one per line)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", dest="json_out", default=None)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    with open(args.urls, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    out = []
    for u in urls:
        try:
            fd = triage(u, timeout=args.timeout)
        except Exception as e:
            print(f"[!] {u}: {e}", file=sys.stderr)
            continue

        if fd.issues or fd.cors:
            print(f"[{fd.status}] {fd.url} :: {', '.join(fd.issues) or 'no-issues'} :: ACAO={fd.cors or '-'}")
        out.append(fd.__dict__)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
