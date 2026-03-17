from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    OPENAI_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o-mini"
    FPE_KEY: str = ""
    FPE_TWEAK: str = ""
    AUDITCHAIN_STORAGE: str = "sqlite"
    AUDITCHAIN_DB_PATH: str = "auditchain.db"
    DEBUG: bool = True

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
