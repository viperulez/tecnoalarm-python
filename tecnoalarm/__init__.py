"""tecnoalarm — Python client for Tecnoalarm alarm panels over TCP."""

__version__ = "1.0.0"

from .client import (
    Connection,
    login,
    read_panel_info,
    read_panel_status,
    read_group_status,
    read_permissions,
    read_description,
    read_all_zones,
    read_open_zones,
    read_events,
    do_arm,
    do_disarm,
    do_remote,
    isolate_zone,
    reintegrate_zone,
    full_sync,
    watch,
)
