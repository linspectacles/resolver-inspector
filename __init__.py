"""LinSpectacles Resolver Inspector package."""

APPLET_ID = "linspectacles-resolver-inspector"
APPLET_NAME = "Resolver Inspector"
APPLET_VERSION = "0.0.14"


def create_applet(parent=None):
    from .resolver_inspector.applet import create_applet as _create
    return _create(parent)
