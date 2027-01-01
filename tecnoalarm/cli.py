"""Command-line interface for the tecnoalarm client."""

import argparse
import json
import logging
import os
import sys

from . import client


def cmd_status(conn, session, model_id, nationality, args):
    info = client.read_panel_info(conn, session)
    status = client.read_panel_status(conn, session)
    group = client.read_group_status(conn, session, model_id)
    perms = client.read_permissions(conn, session, model_id)

    if args.json:
        print(json.dumps({"panel": info, "status": status, **group,
                           "permissions": perms}, indent=2))
        return

    print(f"Panel: {info['model']} (id={info['model_id']})")
    print(f"  FW: nature={status['firmware_nature']} release={status['firmware_release']}"
          f"  HW: {status['hardware_release']}")
    print(f"  Supply: {status['supply_voltage_raw']}  Battery: {status['battery_voltage_raw']}")

    active_flags = [k for k, v in status["general"].items()
                    if v and not k.startswith("reserved") and not k.startswith("system_ok")]
    if active_flags:
        print(f"  Flags: {', '.join(active_flags)}")
    else:
        print("  Flags: system_ok (all clear)")

    print(f"\nPrograms ({len(perms['programs'])} authorized):")
    for p in group["programs"]:
        if p["program"] not in perms["programs"]:
            continue
        name = client.read_description(conn, session, "program", p["program"] - 1,
                                       model_id, nationality)
        marker = "*" if p["armed"] else " "
        extra = ""
        if p["alarm"]:
            extra += " ALARM"
        if p["prealarm"]:
            extra += " PREALARM"
        if p["alarm_memory"]:
            extra += " MEM"
        print(f"  [{marker}] P{p['program']:2d}: {p['state_name']:12s} {name}{extra}")

    print(f"\nRemotes (access={'yes' if perms['remote_access'] else 'no'}):")
    for r in group["remotes"]:
        if r["on"]:
            name = client.read_description(conn, session, "remote", r["remote"] - 1,
                                           model_id, nationality)
            print(f"    T{r['remote']:2d}: ON  {name}")


def cmd_panel_status(conn, session, model_id, nationality, args):
    status = client.read_panel_status(conn, session)
    if args.json:
        print(json.dumps(status, indent=2))
        return
    print(f"FW nature={status['firmware_nature']} release={status['firmware_release']}"
          f"  HW={status['hardware_release']}"
          f"  Vocab={status['vocabulary_nature']}.{status['vocabulary_release']}")
    print(f"Supply voltage: {status['supply_voltage_raw']}  "
          f"Battery voltage: {status['battery_voltage_raw']}")
    print(f"Phone call: {status['phone_call_active']}  "
          f"Answerer: {status['answerer_active']}  "
          f"Secure: {status['secure_connection']}")
    print("\nGeneral flags:")
    for name, val in status["general"].items():
        if val:
            print(f"  {name}")


def cmd_programs(conn, session, model_id, nationality, args):
    group = client.read_group_status(conn, session, model_id)
    perms = client.read_permissions(conn, session, model_id)
    for p in group["programs"]:
        p["name"] = client.read_description(conn, session, "program", p["program"] - 1,
                                            model_id, nationality)
        p["enabled"] = p["program"] in perms["programs"]
    if args.json:
        print(json.dumps(group["programs"], indent=2))
        return
    for p in group["programs"]:
        marker = "*" if p["armed"] else " "
        en = "+" if p["enabled"] else "-"
        print(f"  [{marker}]{en} P{p['program']:2d}: {p['state_name']:12s} {p['name']}")


def cmd_remotes(conn, session, model_id, nationality, args):
    group = client.read_group_status(conn, session, model_id)
    perms = client.read_permissions(conn, session, model_id)
    for r in group["remotes"]:
        r["name"] = client.read_description(conn, session, "remote", r["remote"] - 1,
                                            model_id, nationality)
        r["enabled"] = perms["remote_access"]
    if args.json:
        print(json.dumps(group["remotes"], indent=2))
        return
    for r in group["remotes"]:
        state = "ON " if r["on"] else "OFF"
        print(f"  T{r['remote']:2d}: {state}  {r['name']}")


def cmd_zones(conn, session, model_id, nationality, args):
    zones = client.read_all_zones(conn, session, model_id)
    for z in zones:
        z["name"] = client.read_description(conn, session, "zone", z["zone"] - 1,
                                            model_id, nationality)
    if args.filter == "open":
        zones = [z for z in zones if z["open"]]
    elif args.filter == "isolated":
        zones = [z for z in zones if z["isolated"]]
    if args.json:
        print(json.dumps(zones, indent=2))
        return
    if not zones:
        print("  (no zones match filter)")
        return
    for z in zones:
        flags = []
        if z["open"]:
            flags.append("OPEN")
        if z["isolated"]:
            flags.append("ISOLATED")
        flag_str = f" [{', '.join(flags)}]" if flags else ""
        print(f"  Z{z['zone']:3d}: {z['name']}{flag_str}")


def cmd_code_names(conn, session, model_id, nationality, args):
    codes = client.read_all_descriptions(conn, session, "code", model_id, nationality)
    if args.json:
        print(json.dumps(codes, indent=2))
        return
    for c in codes:
        print(f"  Cod{c['code']:3d}: {c['name']}")


def cmd_events(conn, session, model_id, nationality, args):
    result = client.read_events(conn, session, model_id, limit=args.limit)
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"Event log (start_index={result['start_index']}, showing {len(result['events'])}):")
    for ev in result["events"]:
        print(f"  [{ev['index']:4d}] {ev['timestamp']}  "
              f"event={ev['event']:4d} arg={ev['argument']:4d} "
              f"d1={ev['detail_1']:2d} d2={ev['detail_2']:2d}")


def cmd_permissions(conn, session, model_id, nationality, args):
    perms = client.read_permissions(conn, session, model_id)
    if args.json:
        print(json.dumps(perms, indent=2))
        return
    print(f"Authorized programs: {', '.join(str(p) for p in perms['programs'])}")
    print(f"Remote access: {perms['remote_access']}")
    print(f"Program mask: 0x{perms['program_mask']:08X}")


def cmd_open_zones(conn, session, model_id, nationality, args):
    zones = client.read_open_zones(conn, session, args.program - 1)
    result = [z + 1 for z in zones]
    if args.json:
        print(json.dumps({"program": args.program, "open_zones": result}))
        return
    if result:
        print(f"Open zones for program {args.program}: {', '.join(map(str, result))}")
    else:
        print(f"No open zones for program {args.program}")


def cmd_sync(conn, session, model_id, nationality, args):
    result = client.full_sync(conn, session, model_id, nationality)
    print(json.dumps(result, indent=2))


def cmd_arm(conn, session, model_id, nationality, args):
    for prog in dict.fromkeys(args.programs):
        excluded = client.do_arm(conn, session, model_id, prog, args.exclude_open)
        suffix = ""
        if excluded:
            suffix = f"; excluded zones {', '.join(str(z + 1) for z in excluded)}"
        print(f"program {prog + 1} armed{suffix}", flush=True)


def cmd_disarm(conn, session, model_id, nationality, args):
    for prog in dict.fromkeys(args.programs):
        client.do_disarm(conn, session, model_id, prog)
        print(f"program {prog + 1} disarmed", flush=True)


def cmd_partial(conn, session, model_id, nationality, args):
    client.send_priority(conn, session)
    client.make_oper(conn, session, client.OP_PARTIAL_START, args.program - 1)
    print(f"program {args.program} partial arm started")


def cmd_partial_end(conn, session, model_id, nationality, args):
    client.send_priority(conn, session)
    client.make_oper(conn, session, client.OP_PARTIAL_END, args.program - 1)
    print(f"program {args.program} partial arm ended")


def cmd_remote_on(conn, session, model_id, nationality, args):
    client.do_remote(conn, session, model_id, args.remote - 1, True)
    print(f"remote {args.remote} ON")


def cmd_remote_off(conn, session, model_id, nationality, args):
    client.do_remote(conn, session, model_id, args.remote - 1, False)
    print(f"remote {args.remote} OFF")


def cmd_isolate(conn, session, model_id, nationality, args):
    if session != 1:
        raise OSError("zone isolation requires a master access code (session=1)")
    client.isolate_zone(conn, session, args.zone - 1)
    print(f"zone {args.zone} isolated")


def cmd_reintegrate(conn, session, model_id, nationality, args):
    if session != 1:
        raise OSError("zone reintegration requires a master access code (session=1)")
    client.reintegrate_zone(conn, session, args.zone - 1)
    print(f"zone {args.zone} reintegrated")


def cmd_mem_clear(conn, session, model_id, nationality, args):
    client.send_priority(conn, session)
    client.make_oper(conn, session, client.OP_MEM_CLEAR, 0)
    print("alarm memory cleared")


def cmd_watch(args, key, appid, code):
    print(f"watching {args.host}:{args.port} every {args.interval:g}s; Ctrl-C to stop",
          file=sys.stderr)
    try:
        for event in client.watch(args.host, args.port, key, appid, code, args.interval):
            print(json.dumps(event), flush=True)
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------------------
# CLI parser
# ---------------------------------------------------------------------------

def _one_based(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n - 1


def _one_based_keep(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def build_parser():
    p = argparse.ArgumentParser(description="Tecnoalarm panel client")
    p.add_argument("host", help="panel IP or hostname")
    p.add_argument("--port", type=int, default=10001)
    p.add_argument("--passphrase", help="network passphrase (or TECNOALARM_PASSPHRASE)")
    p.add_argument("--code", help="user PIN 4-6 digits (or TECNOALARM_CODE)")
    p.add_argument("--appid", type=lambda x: int(x, 0), default=1,
                   help="16-bit app ID (default: 1)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true", help="JSON output for all commands")
    p.add_argument("--debug", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")

    sub = p.add_subparsers(dest="command")

    sub.add_parser("status", help="panel status summary (default)")
    sub.add_parser("panel-status", help="full decoded panel status with all flags")
    sub.add_parser("programs", help="program states and names")
    sub.add_parser("remotes", help="remote states and names")
    sub.add_parser("permissions", help="user permissions")
    sub.add_parser("sync", help="full state dump as JSON")

    z = sub.add_parser("zones", help="zone states and names")
    z.add_argument("--filter", choices=("all", "open", "isolated"), default="all")

    sub.add_parser("code-names", help="code labels (never shows PIN digits)")

    ev = sub.add_parser("events", help="event log")
    ev.add_argument("--limit", type=int, default=50, help="0 = all events")

    oz = sub.add_parser("open-zones", help="zones blocking a program from arming")
    oz.add_argument("program", type=_one_based_keep)

    arm = sub.add_parser("arm", help="arm programs")
    arm.add_argument("programs", nargs="+", type=_one_based, metavar="PROGRAM")
    arm.add_argument("--exclude-open", action="store_true",
                     help="auto-exclude open zones instead of failing")

    dis = sub.add_parser("disarm", help="disarm programs")
    dis.add_argument("programs", nargs="+", type=_one_based, metavar="PROGRAM")

    for name, hlp in [("partial", "start partial arm"),
                      ("partial-end", "end partial arm")]:
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("program", type=_one_based_keep)

    for name, hlp in [("remote-on", "turn remote on"),
                      ("remote-off", "turn remote off")]:
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("remote", type=_one_based_keep)

    for name, hlp in [("isolate", "isolate zone (master code)"),
                      ("reintegrate", "reintegrate zone (master code)")]:
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("zone", type=_one_based_keep)

    sub.add_parser("mem-clear", help="clear alarm memory")

    w = sub.add_parser("watch", help="poll and print state changes as JSON lines")
    w.add_argument("--interval", type=float, default=30.0, help="seconds between polls (min 5)")

    return p


COMMANDS = {
    "status": cmd_status,
    "panel-status": cmd_panel_status,
    "programs": cmd_programs,
    "remotes": cmd_remotes,
    "zones": cmd_zones,
    "code-names": cmd_code_names,
    "events": cmd_events,
    "permissions": cmd_permissions,
    "open-zones": cmd_open_zones,
    "sync": cmd_sync,
    "arm": cmd_arm,
    "disarm": cmd_disarm,
    "partial": cmd_partial,
    "partial-end": cmd_partial_end,
    "remote-on": cmd_remote_on,
    "remote-off": cmd_remote_off,
    "isolate": cmd_isolate,
    "reintegrate": cmd_reintegrate,
    "mem-clear": cmd_mem_clear,
}


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.debug:
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(levelname)s %(message)s",
                            datefmt="%H:%M:%S")
    elif args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                            datefmt="%H:%M:%S")

    passphrase = args.passphrase or os.getenv("TECNOALARM_PASSPHRASE")
    code = args.code or os.getenv("TECNOALARM_CODE")
    if not passphrase:
        print("ERROR: --passphrase or TECNOALARM_PASSPHRASE required", file=sys.stderr)
        sys.exit(1)
    if not code:
        print("ERROR: --code or TECNOALARM_CODE required", file=sys.stderr)
        sys.exit(1)
    if not code.isdigit() or not 4 <= len(code) <= 6:
        print("ERROR: code must be 4-6 digits", file=sys.stderr)
        sys.exit(1)

    key = client.make_key(passphrase)
    command = args.command or "status"

    if command == "watch":
        if args.interval < 5:
            print("ERROR: watch interval must be >= 5 seconds", file=sys.stderr)
            sys.exit(1)
        cmd_watch(args, key, args.appid, code)
        return

    if command not in COMMANDS:
        print(f"Unknown command: {command}", file=sys.stderr)
        sys.exit(1)

    conn = None
    try:
        conn = client.Connection(args.host, args.port, key, args.timeout)
        session, clock = client.login(conn, args.appid, code)
        info = client.read_panel_info(conn, session)
        model_id = info["model_id"]
        nationality = info["firmware_nature"]

        client.logger.info("connected: %s (id=%d) session=%d",
                           info["model"], model_id, session)

        COMMANDS[command](conn, session, model_id, nationality, args)

    except (OSError, ConnectionError) as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    main()
