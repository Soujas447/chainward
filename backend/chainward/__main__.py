"""Start the control plane: `python -m chainward`."""
import os

import uvicorn

from chainward import config

# The web server in front reuses idle connections. If this side closed them first (uvicorn's default is 5 s),
# a request sent at that moment would fail, so we keep them open for longer than any proxy does.
if __name__ == "__main__":  # worker processes import this file again
    uvicorn.run("chainward.main:app", host=os.getenv("CHAINWARD_HOST", "127.0.0.1"), port=int(os.getenv("CHAINWARD_PORT", "8000")),
                timeout_keep_alive=130, access_log=False, workers=config.WORKERS)
