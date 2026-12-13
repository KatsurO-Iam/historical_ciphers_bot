import pytest

from config import load_token


def test_token_from_custom_path(tmp_path, monkeypatch):
    monkeypatch.delenv("BOT_TOKEN", raising=False)
    env_file = tmp_path / "custom.env"
    env_file.write_text("BOT_TOKEN=example\n", encoding="utf-8")
    assert load_token(env_file) == "example"


def test_token_from_environment_has_priority(tmp_path, monkeypatch):
    monkeypatch.setenv("BOT_TOKEN", "  from-environment  ")
    env_file = tmp_path / ".env"
    env_file.write_text("BOT_TOKEN=from-file\n", encoding="utf-8")
    assert load_token(env_file) == "from-environment"


def test_missing_token_raises_value_error(tmp_path, monkeypatch):
    monkeypatch.delenv("BOT_TOKEN", raising=False)
    with pytest.raises(ValueError, match="BOT_TOKEN"):
        load_token(tmp_path / "missing.env")
