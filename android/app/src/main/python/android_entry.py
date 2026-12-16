"""Starts the dashboard server inside the Android app (called from ServerService.kt)."""
import os
import threading

_server = None


def start(data_dir, web_dir, password, port):
    global _server
    if _server is not None:
        return
    os.environ["DATA_DIR"] = data_dir
    os.environ["STATIC_DIR"] = web_dir
    os.environ["DASH_PASSWORD"] = password
    import uvicorn
    import app

    config = uvicorn.Config(app.app, host="127.0.0.1", port=int(port), log_level="warning",
                            loop="asyncio", http="h11", ws="none", lifespan="on")
    _server = uvicorn.Server(config)
    threading.Thread(target=_server.run, name="uvicorn", daemon=True).start()
