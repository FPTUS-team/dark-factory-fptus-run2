"""`python -m app`: serve on 0.0.0.0:$PORT (default 8080), keeping state under $DATA_DIR."""
import os
import signal
import sys

from .server import Service, make_server


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "./data")
    service = Service(data_dir)
    server = make_server(service, "0.0.0.0", port)
    # Every response is on disk before it is sent, so stopping needs no clean-up.
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    print(f"exposure listening on {port}, state in {data_dir}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
