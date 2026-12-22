from backend.env_loader import load_env_file

KEY = "GOOGLE_SAFE_BROWSING_API_KEY"


def test_loads_key_when_unset(tmp_path):
    f = tmp_path / ".env"
    f.write_text(f'# c\n{KEY}="abc123"\nOTHER=x\n', encoding="utf-8")
    env: dict[str, str] = {}
    assert load_env_file(f, env) is True
    assert env == {KEY: "abc123"}


def test_does_not_override_existing(tmp_path):
    f = tmp_path / ".env"
    f.write_text(f"{KEY}=from_file\n", encoding="utf-8")
    env = {KEY: "from_process"}
    load_env_file(f, env)
    assert env[KEY] == "from_process"


def test_missing_file_is_ignored(tmp_path):
    env: dict[str, str] = {}
    assert load_env_file(tmp_path / "nope", env) is False
    assert env == {}
