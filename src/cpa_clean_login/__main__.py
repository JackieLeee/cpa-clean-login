"""CLI entrypoint for CPA Clean Login."""

from __future__ import annotations

import argparse
import os

import uvicorn

from .app import create_app
from .config import ENV_DATA_DIR
from .storage import StateStore


def main() -> None:
    parser = argparse.ArgumentParser(description="CPA Clean Login sidecar server")
    parser.add_argument("--host", default=None, help="Bind host (default from config or 0.0.0.0)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from config or 8320)")
    parser.add_argument("--data-dir", default=None, help="Data directory (default ~/.config/cpa-clean-login)")
    args = parser.parse_args()

    if args.data_dir:
        os.environ[ENV_DATA_DIR] = args.data_dir

    store = StateStore(args.data_dir)
    cfg = store.get_config()
    host = args.host or cfg.listen_host
    port = args.port or cfg.listen_port

    print(f"[cpa-clean-login] Data dir: {store.data_dir}")
    print(f"[cpa-clean-login] Listening on http://{host}:{port}")
    if store.generated_admin_token:
        print("=" * 64)
        print(f"[cpa-clean-login] Initial Admin Token: {store.generated_admin_token}")
        print("[cpa-clean-login] Save this token to sign in to the Web UI.")
        print("=" * 64)

    app = create_app(store=store)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
