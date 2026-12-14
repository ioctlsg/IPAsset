import os


class Settings:
    DATABASE_URL: str = os.environ.get(
        "DATABASE_URL", "postgresql://ipasset:change-me-strong-password@localhost:5432/ipasset"
    )
    REDIS_URL: str = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "insecure-dev-key")
    JWT_TTL_HOURS: int = int(os.environ.get("JWT_TTL_HOURS", "12"))
    ADMIN_USERNAME: str = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.environ.get("ADMIN_PASSWORD", "admin")
    # Celery task routing
    SCAN_TASK_NAME: str = "app.tasks.scan_subnet"


settings = Settings()
