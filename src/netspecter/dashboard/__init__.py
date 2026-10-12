"""
NetSpecter Web Dashboard & Real-Time Management Package.
Hosts the FastAPI server, WebSocket telemetry broker, and interactive SOC frontend.
"""

from __future__ import annotations

from netspecter.dashboard.app import app, create_app
from netspecter.dashboard.manager import scan_manager
from netspecter.dashboard.storage import scan_storage

__all__ = ["app", "create_app", "scan_manager", "scan_storage"]
