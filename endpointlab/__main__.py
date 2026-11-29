import argparse
import json

from .server import create_server
from .store import ROOT, build


def main():
    parser = argparse.ArgumentParser(description="Replay and investigate captured endpoint logs")
    parser.add_argument("command", choices=["build", "serve"])
    parser.add_argument("--database", default=str(ROOT / "runtime/evidence.sqlite"))
    parser.add_argument("--port", type=int, default=8782)
    args = parser.parse_args()
    if args.command == "build":
        print(json.dumps(build(args.database), indent=2))
    else:
        server = create_server(args.database, args.port)
        print(f"Endpoint investigation: http://127.0.0.1:{server.server_address[1]}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


if __name__ == "__main__":
    main()
