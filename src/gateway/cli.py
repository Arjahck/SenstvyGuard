"""SenstvyGuard decision service: setup and serving.

  uv run src/gateway/cli.py import-register examples/register.yaml   # the company's register (a new version)
  uv run src/gateway/cli.py import-agents examples/agents.yaml       # agent profiles -> the agent registry
  uv run src/gateway/cli.py init-policy                              # the default policy, if none is active
  uv run src/gateway/cli.py set-admin-password                       # local admin login for the admin UI
  uv run src/gateway/cli.py serve decide|admin                       # :8700 decide app (one worker), :8701 admin app + UI

Add --config <file> before the command to use another config than configs/gateway.yaml.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway import config as gconfig  # noqa: E402
from gateway import policy as pol  # noqa: E402
from gateway.auth import hash_password  # noqa: E402
from gateway.store import Store  # noqa: E402

SIDE_EFFECT_PREFIXES = ("send", "create", "update", "delete", "remove", "post", "write", "place", "submit", "book",
                        "approve", "cancel", "set", "add", "assign", "close", "open_", "transfer", "pay", "order", "notify")


def load_yaml(path: str) -> tuple[Path, dict]:
    import yaml
    p = Path(path)
    if not p.exists():
        sys.exit(f"{p}: not found")
    return p, yaml.safe_load(p.read_text())


def cmd_import_register(store: Store, path: str) -> None:
    """YAML: `register:` (list of entries) and optionally `company_id` and `company_name` (or `profile.name`)."""
    p, data = load_yaml(path)
    name = data.get("company_name") or (data.get("profile") or {}).get("name") or p.stem
    cid = data.get("company_id") or p.stem
    entries = [dict(e) for e in data["register"]]
    v = store.save("register", {"company_id": cid, "company_name": name, "entries": entries}, note=f"imported from {p.name}")
    print(f"register v{v}: {len(entries)} entries ({name})")


def cmd_import_agents(store: Store, path: str) -> None:
    """YAML: `agents:` with id, name, type, owner_department, purpose and tools (each with a `name`). An agent with a
    side-effect tool (send_*, create_*, ...) is blocked when flagged; the others are routed to the safe destination."""
    p, data = load_yaml(path)
    agents = []
    for a in data["agents"]:
        tools = [t["name"] if isinstance(t, dict) else str(t) for t in a.get("tools") or []]
        side = [t for t in tools if t.lower().startswith(SIDE_EFFECT_PREFIXES)]
        agents.append({"id": a["id"], "name": a["name"], "type": a.get("type"), "owner": a.get("owner_department"),
                       "purpose": a.get("purpose", ""), "tools": tools, "side_effect_tools": side,
                       "on_flag": "block" if side else "route_safe"})
    v = store.save("agents", {"agents": agents}, note=f"imported from {p.name}")
    print(f"agents v{v}: {len(agents)} agents (on_flag block for agents with side-effect tools)")


def cmd_init_policy(store: Store, cfg) -> None:
    if store.active("policy"):
        print(f"policy v{store.active_version('policy')} is already active")
        return
    p = pol.with_defaults(None)
    assert not pol.validate_policy(p, cfg.decoder_names())
    print(f"policy v{store.save('policy', p, note='default policy')}")


def cmd_set_password(store: Store) -> None:
    pw = os.environ.get("SG_ADMIN_PASSWORD") or getpass.getpass("admin password: ")
    if len(pw) < 10:
        sys.exit("use at least 10 characters")
    if not os.environ.get("SG_ADMIN_PASSWORD") and getpass.getpass("again: ") != pw:
        sys.exit("passwords differ")
    store.set_setting("admin_password", hash_password(pw))
    print("admin password set")


def cmd_serve(cfg, which: str) -> None:
    import uvicorn
    if which == "decide":
        from gateway.decide_app import create_app
        app, c = create_app(cfg), cfg.raw["decide"]
        if not cfg.decide_key:
            print("warning: SG_DECIDE_KEY is not set; the decide API has no authentication (local dev only)")
    else:
        from gateway.admin_app import create_app
        app, c = create_app(cfg), cfg.raw["admin"]
    uvicorn.run(app, host=c["host"], port=int(c["port"]), workers=1, log_level="info")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("import-register").add_argument("file")
    sub.add_parser("import-agents").add_argument("file")
    sub.add_parser("init-policy")
    sub.add_parser("set-admin-password")
    sub.add_parser("serve").add_argument("which", choices=["decide", "admin"])
    a = ap.parse_args()
    cfg = gconfig.load(a.config)
    if a.cmd == "serve":
        return cmd_serve(cfg, a.which)
    store = Store(cfg.db_path)
    if a.cmd == "import-register":
        cmd_import_register(store, a.file)
    elif a.cmd == "import-agents":
        cmd_import_agents(store, a.file)
    elif a.cmd == "init-policy":
        cmd_init_policy(store, cfg)
    elif a.cmd == "set-admin-password":
        cmd_set_password(store)


if __name__ == "__main__":
    main()
