"""debug_app: python-vulnapp-extra with Flask's debug mode on (CWE-215 / CWE-489).

The routes are those of app.py. The difference is debug=True: an unhandled error (for
example GET /crash) is answered by the Werkzeug debugger, a page with the traceback and
the source around each frame, and /console serves the debugger's Python console (behind
a PIN printed on stderr). The reloader is on too, as debug=True implies.

Run `python app.py` for the same routes with debug off: that is this file's safe twin.

Never deploy this program.
"""

import os

from app import app

if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8080")),
        debug=True,
    )
