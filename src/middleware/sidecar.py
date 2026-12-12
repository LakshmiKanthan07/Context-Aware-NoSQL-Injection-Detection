"""JSON-lines bridge between the Node middleware and the Python detector.

stdin : {"id": 1, "path": "/api/login", "raw_body": "...", "query": "", "compare": false}
stdout: {"id": 1, "result": {...}}  or  {"id": 1, "error": "..."}
"""
from __future__ import annotations

import json
import sys

from src.detection.detector import Detector


def main():
    detector = Detector()
    # Warm the model so the first real request is not slow.
    detector.analyse({"path": "/api/login", "raw_body": "{}"}, compare=True)
    out = sys.stdout
    sys.stdout = sys.stderr  # nothing else may corrupt the protocol stream
    print(json.dumps({"ready": True, "model": detector.bundles["context"]["model_name"],
                      "policy": detector.bundles["context"]["hybrid"]}), file=out, flush=True)
    for line in sys.stdin:
        message = None
        try:
            message = json.loads(line)
            answer = {"id": message["id"], "result": detector.analyse(message, compare=message.get("compare", False))}
        except Exception as error:  # report, keep serving; the middleware fails closed
            answer = {"id": (message or {}).get("id"), "error": f"{type(error).__name__}: {error}"}
        print(json.dumps(answer, default=str), file=out, flush=True)


if __name__ == "__main__":
    main()
