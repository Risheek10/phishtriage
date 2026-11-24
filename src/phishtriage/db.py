"""P4: SQLite storage."""


def init_db(path: str = "phishtriage.db"):
    raise NotImplementedError


def save_result(path: str, verdict) -> None:
    raise NotImplementedError


def list_results() -> list:
    raise NotImplementedError
