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
    SCAN_OS: bool = os.environ.get("SCAN_OS", "true").lower() in ("1", "true", "yes")
    # Accuracy gate for osmatch entries nmap reports (it emits low-confidence guesses too)
    OS_MIN_ACCURACY: int = int(os.environ.get("OS_MIN_ACCURACY", "70"))

    # --- CCTV classification -------------------------------------------------
    # A second, narrow pass against hosts that already look like cameras: the
    # brand-private ports Hikvision/Dahua use (absent from nmap's top-100) plus
    # nmap's banner scripts. Set CAMERA_PROBE=false for a zero-extra-traffic scan.
    CAMERA_PROBE: bool = os.environ.get("CAMERA_PROBE", "true").lower() in ("1", "true", "yes")
    # Brand-private ports. The worker also adds each candidate's own open web and
    # RTSP ports automatically, so the banner scripts run where a banner exists.
    # 554 is repeated here on purpose: SCAN_PORTS may be a custom list without it.
    CAMERA_PORTS: str = os.environ.get("CAMERA_PORTS", "554,37777,51208,2020,8200,8088,8001,7554,8554,10554")
    CAMERA_SCRIPTS: str = os.environ.get("CAMERA_SCRIPTS", "http-title,http-server-header,rtsp-methods")
    # Per-batch wall clock, and per-host clock inside it: a camera whose web
    # server hangs must slow one host down, not the whole /24. When the per-host
    # clock does fire, that host simply contributes no camera evidence, so it has
    # to be long enough for a scripted -sV pass to finish (a second or two per
    # port) — 45s was too tight and threw away whole results.
    CAMERA_TIMEOUT_SECONDS: int = int(os.environ.get("CAMERA_TIMEOUT_SECONDS", "600"))
    CAMERA_HOST_TIMEOUT_SECONDS: int = int(os.environ.get("CAMERA_HOST_TIMEOUT_SECONDS", "180"))
    # Below this, the device stays unclassified rather than being labelled a guess.
    DEVICE_MIN_CONFIDENCE: int = int(os.environ.get("DEVICE_MIN_CONFIDENCE", "25"))


settings = Settings()
