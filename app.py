#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local / Render entry point. All logic lives in api/index.py (single source)."""

import importlib.util
import pathlib
import sys

_path = pathlib.Path(__file__).resolve().parent / "api" / "index.py"
_spec = importlib.util.spec_from_file_location("ob56_api_index", _path)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["ob56_api_index"] = _mod
_spec.loader.exec_module(_mod)

app = _mod.app

if __name__ == "__main__":
    import os

    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
