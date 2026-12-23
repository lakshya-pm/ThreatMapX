"""Commands for the machine that runs ThreatMapX, for when the dashboard can't be used.

python -m threatmapx.admin password            make a new dashboard password and end all sessions
python -m threatmapx.admin add-server NAME     connect a server and print its token
python -m threatmapx.admin protect ADDRESS     never block this address, and unblock it now
python -m threatmapx.admin auto-block on|off   block attackers without asking
python -m threatmapx.admin unblock-all         lift every block and turn automatic blocking off
python -m threatmapx.admin totals              lifetime totals from real traffic
"""
import argparse
import ipaddress

from threatmapx import blocking, totals
from threatmapx.auth import reset_password
from threatmapx.config import Settings
from threatmapx.geo import Geo
from threatmapx.service import Service
from threatmapx.store import Store


def show(t: dict) -> str:
    lines = [f"Days running         {t['days']} (connected for {t['hours']} h)",
             f"Attacks detected     {t['attacks']} from {t['attackers']} addresses",
             f"Addresses blocked    {t['blocked']}",
             f"False alarms         {t['false_alarms']} of {t['reviewed']} alerts you reviewed",
             f"Log lines read       {t['lines']}"]
    return "\n".join(lines + [f"  {k['count']:>7}  {k['label']}" for k in t["kinds"]])


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="threatmapx.admin", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("password")
    add = commands.add_parser("add-server")
    add.add_argument("name")
    add.add_argument("--address", default="", help="public address of that server, to place it on the map")
    commands.add_parser("protect").add_argument("address")
    commands.add_parser("auto-block").add_argument("state", choices=("on", "off"))
    commands.add_parser("unblock-all")
    commands.add_parser("totals")
    args = parser.parse_args(argv)
    settings = Settings()
    store = Store(settings.db_path)
    service = Service(store, Geo(settings.geoip_db))

    if args.command == "password":
        print(reset_password(store))
    elif args.command == "add-server":
        print(service.add_server(args.name, country=service.geo.country(args.address.strip()))[1])
    elif args.command == "protect":
        try:
            address = str(ipaddress.ip_network(args.address, strict=False))
        except ValueError:
            parser.error(f"{args.address} is not an address or a range such as 203.0.113.0/24")
        policy = store.policy()
        store.set_setting("policy", policy | {"never_block": sorted({*policy["never_block"], address})})
        for block in store.active_blocks():
            if blocking.on_list(block["ip"], [address]):
                service.unblock(block["id"])
        print(f"{args.address} will never be blocked.")
    elif args.command == "auto-block":
        store.set_setting("policy", store.policy() | {"auto_block": args.state == "on"})
        print(f"Automatic blocking is {args.state}.")
    elif args.command == "unblock-all":
        store.set_setting("policy", store.policy() | {"auto_block": False})
        blocks = store.active_blocks()
        for block in blocks:
            service.unblock(block["id"])
        print(f"Blocks lifted: {len(blocks)}. Automatic blocking is off. The firewall follows within 10 seconds.")
    else:
        print(show(totals.view(store)))


if __name__ == "__main__":
    main()
