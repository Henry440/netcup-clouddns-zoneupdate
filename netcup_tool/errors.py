"""Fehlerklassen."""

class UserError(Exception):
    """Fehler mit verständlicher Meldung für die Oberfläche."""


class Locked(ValueError):
    """Eintrag ist nicht übertragbar und nicht bearbeitbar (SOA, Apex-NS, Typ nicht unterstützt)."""


class NetcupError(Exception):
    pass


class ApiError(NetcupError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status
