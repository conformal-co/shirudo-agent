# SPDX-License-Identifier: BSD-2-Clause
import os, sys, time
import jwt.algorithms as a
import urllib3.response as r
import jwt, urllib3
print("PYTHONPATH=%s" % os.environ.get("PYTHONPATH"))
print("pyjwt %s is_pem_format patch: %s" % (jwt.__version__, getattr(a.is_pem_format, "__shirudo_patch__", None)))
print("urllib3 %s read_chunked patch: %s" % (urllib3.__version__, getattr(r.HTTPResponse.read_chunked, "__shirudo_patch__", None)))
print("app module from /app importable:", os.path.exists("/app/check.py") and "/app" in sys.path)
sys.stdout.flush()
if "--sleep" in sys.argv: time.sleep(3600)
