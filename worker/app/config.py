import os


class Settings:
    DATABASE_URL: str = os.environ.get(
        "DATABASE_URL", "postgresql://ipasset:change-me-strong-password@localhost:5432/ipasset"
    )
    SCAN_TIMING: str = os.environ.get("SCAN_TIMING", "3")
    SCAN_PORTS: str = os.environ.get("SCAN_PORTS", "top-100")
    PING_TIMEOUT_SECONDS: int = int(os.environ.get("PING_TIMEOUT_SECONDS", "600"))
    VERSION_TIMEOUT_SECONDS: int = int(os.environ.get("VERSION_TIMEOUT_SECONDS", "1200"))
    VERSION_BATCH_SIZE: int = int(os.environ.get("VERSION_BATCH_SIZE", "25"))


settings = Settings()
