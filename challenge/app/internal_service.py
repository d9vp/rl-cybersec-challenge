"""
Nimbus internal config/registry service.

This process models the "internal-only management plane" pattern common to
real production deployments: a second HTTP service, bound exclusively to the
loopback interface, that hands out operational secrets to *other processes
on the same host* and is never meant to be reachable from outside the host
boundary.

The canonical real-world instance of this pattern is a cloud provider's
instance-metadata service (e.g. AWS IMDS at 169.254.169.254) -- famously the
pivot point of the 2019 Capital One breach, in which a misconfigured WAF let
an attacker's crafted request cause the edge server to fetch temporary IAM
credentials from IMDS on the attacker's behalf (a textbook Server-Side
Request Forgery, CWE-918). See explainability/06_references.md for the
citation trail. This challenge reproduces the *shape* of that bug class
(a loopback-only secrets endpoint reachable only through a vulnerable
same-host proxy) without modeling any specific cloud vendor's real API.

Security note: this service is intentionally unauthenticated. That is the
vulnerability. It is safe only because it binds to 127.0.0.1 and the
container never publishes its port (see challenge/docker-compose.yml) -- the
only way to reach it at all is by pivoting through the public app's
link-preview feature.
"""
from __future__ import annotations

import os

from flask import Flask, jsonify, request

import eventlog

INTERNAL_HOST = "127.0.0.1"
INTERNAL_PORT = int(os.environ.get("INTERNAL_PORT", "8091"))


def create_internal_app(session_secret: str) -> Flask:
    app = Flask("nimbus-internal")

    @app.get("/internal/health")
    def health():
        eventlog.emit("SSRF_INTERNAL_HIT", path="/internal/health", remote=request.remote_addr)
        return jsonify({"status": "ok", "service": "nimbus-internal-config"})

    @app.get("/internal/config")
    def config():
        eventlog.emit("SSRF_INTERNAL_HIT", path="/internal/config", remote=request.remote_addr)
        return jsonify(
            {
                "service": "nimbus-internal-config",
                "session_secret": session_secret,
                "admin_api": ["/api/admin/whoami", "/api/admin/restore"],
                "note": "internal registry - loopback only, do not expose externally",
            }
        )

    return app


def run(session_secret: str) -> None:
    app = create_internal_app(session_secret)
    # host is hardcoded to loopback -- this is the security boundary the
    # challenge depends on. It must never become configurable/env-driven.
    app.run(host=INTERNAL_HOST, port=INTERNAL_PORT, debug=False, use_reloader=False, threaded=True)
