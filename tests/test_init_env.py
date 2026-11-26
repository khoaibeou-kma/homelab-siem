"""Initialization must never rotate an existing password as a side effect."""

from __future__ import annotations

from scripts import init_env

TEMPLATE = (
    "# template\nOPENSEARCH_ADMIN_PASSWORD=replace-me\nOPENSEARCH_HEAP=4g\nDASHBOARDS_PORT=5601\n"
)


def test_new_env_generates_password_instead_of_using_placeholder() -> None:
    content, generated = init_env.merge_env(TEMPLATE, None)
    assert generated
    assert "replace-me" not in content
    assert "OPENSEARCH_HEAP=4g" in content


def test_force_preserves_password_custom_values_comments_and_extra_keys() -> None:
    existing = '# my values\nOPENSEARCH_ADMIN_PASSWORD="Existing-pass123!" # keep\nDASHBOARDS_PORT=7777\nCUSTOM_KEY=custom\n'
    content, generated = init_env.merge_env(TEMPLATE, existing)
    assert not generated
    assert content.startswith(existing)
    assert "OPENSEARCH_HEAP=4g\n" in content
    assert content.count("OPENSEARCH_ADMIN_PASSWORD=") == 1


def test_force_fills_empty_password_and_empty_template_setting() -> None:
    content, generated = init_env.merge_env(
        TEMPLATE, "OPENSEARCH_ADMIN_PASSWORD=''\nOPENSEARCH_HEAP=\n"
    )
    assert generated
    assert "OPENSEARCH_ADMIN_PASSWORD=''" not in content
    assert "OPENSEARCH_HEAP=4g\n" in content


def test_duplicate_empty_password_reuses_existing_nonempty_value() -> None:
    content, generated = init_env.merge_env(
        TEMPLATE, "OPENSEARCH_ADMIN_PASSWORD=Existing123!\nOPENSEARCH_ADMIN_PASSWORD=\n"
    )
    assert not generated
    assert content.count("OPENSEARCH_ADMIN_PASSWORD=Existing123!") == 2


def test_complete_env_is_unchanged() -> None:
    existing = TEMPLATE.replace("replace-me", "Existing123!")
    assert init_env.merge_env(TEMPLATE, existing) == (existing, False)


def test_main_without_force_keeps_existing_file_byte_for_byte(monkeypatch, tmp_path) -> None:
    example = tmp_path / ".env.example"
    env = tmp_path / ".env"
    example.write_text(TEMPLATE, encoding="utf-8")
    env.write_bytes(b"# existing\r\nOPENSEARCH_ADMIN_PASSWORD=keep\r\n")
    original = env.read_bytes()
    monkeypatch.setattr(init_env, "EXAMPLE", example)
    monkeypatch.setattr(init_env, "ENV_FILE", env)
    monkeypatch.setattr("sys.argv", ["init_env.py"])
    assert init_env.main() == 0
    assert env.read_bytes() == original


def test_main_force_does_not_regenerate_an_existing_credential(monkeypatch, tmp_path) -> None:
    example = tmp_path / ".env.example"
    env = tmp_path / ".env"
    example.write_text(TEMPLATE, encoding="utf-8")
    env.write_text("OPENSEARCH_ADMIN_PASSWORD=Existing123!\n", encoding="utf-8")
    monkeypatch.setattr(init_env, "EXAMPLE", example)
    monkeypatch.setattr(init_env, "ENV_FILE", env)
    monkeypatch.setattr("sys.argv", ["init_env.py", "--force"])
    monkeypatch.setattr(
        init_env,
        "generate_password",
        lambda: (_ for _ in ()).throw(AssertionError("rotated password")),
    )
    assert init_env.main() == 0
    assert "OPENSEARCH_ADMIN_PASSWORD=Existing123!\n" in env.read_text(encoding="utf-8")
