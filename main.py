"""tg.bridge entry point (GUI + offline CLI)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    PROJECT_ROOT = Path(sys.executable).parent
else:
    PROJECT_ROOT = Path(__file__).resolve().parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.app import BridgeApp
from src.bridge import (
    convert_sessions_to_tdata,
    convert_tdata_to_session,
    inspect_session_file,
    inspect_tdata_folder,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="tg.bridge — Offline Telegram TData <-> Session+JSON Converter & Inspector"
    )
    parser.add_argument("--inspect", help="Inspect a tdata folder or .session file offline (JSON output)")
    parser.add_argument("--to-session", help="Source tdata folder to convert to .session + .json")
    parser.add_argument("--to-tdata", help="Source .session file to convert to tdata")
    parser.add_argument("--json", help="Optional companion .json path when converting --to-tdata")
    parser.add_argument("--out", default="./output", help="Output directory for CLI conversions")
    parser.add_argument("--passcode", default="", help="Optional local passcode for tdata")
    parser.add_argument("--user-id", type=int, default=0, help="Optional user_id override for --to-tdata")
    args = parser.parse_args()

    if args.inspect:
        target = Path(args.inspect)
        data = (
            inspect_session_file(target, args.json)
            if target.is_file()
            else inspect_tdata_folder(target, passcode=args.passcode)
        )
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0

    if args.to_session:
        res = convert_tdata_to_session(args.to_session, args.out, passcode=args.passcode)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.to_tdata:
        item = {"sessionPath": args.to_tdata, "jsonPath": args.json, "userIdOverride": args.user_id}
        res = convert_sessions_to_tdata([item], args.out, passcode=args.passcode)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    BridgeApp().run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
