import json

import pytest

from phishguard.cli import entrypoint


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    path = tmp_path_factory.mktemp("model") / "phishguard.joblib"
    assert entrypoint(["train", "--rows", "900", "--seed", "2", "--model", str(path)]) == 0
    assert path.exists()
    return str(path)


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        entrypoint(["--version"])
    assert exc.value.code == 0
    assert "phishguard" in capsys.readouterr().out


def test_train_json_output(tmp_path, capsys):
    target = tmp_path / "m.joblib"
    assert entrypoint(["train", "--rows", "600", "--seed", "4", "--model", str(target), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["trained_rows"] > 0
    assert payload["metrics"]["f1"] > 0.9
    assert target.exists()


def test_check_block_exit_code(trained_model, capsys):
    code = entrypoint(["check", "https://paypa1.com/login", "--model", trained_model])
    assert code == 2
    assert "BLOCK" in capsys.readouterr().out


def test_check_allow_exit_code(trained_model, capsys):
    code = entrypoint(["check", "https://support.apple.com/account/security", "--model", trained_model])
    assert code == 0
    assert "ALLOW" in capsys.readouterr().out


def test_check_json_output(trained_model, capsys):
    code = entrypoint([
        "check", "https://аpple.com/verify", "https://example.com",
        "--model", trained_model, "--json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert len(payload["results"]) == 2
    assert payload["results"][0]["decision"] == "block"
    assert payload["results"][0]["forced_by_rules"] is True
    assert payload["results"][1]["decision"] == "allow"


def test_missing_model_is_a_clear_error(tmp_path):
    with pytest.raises(SystemExit) as exc:
        entrypoint(["check", "https://example.com", "--model", str(tmp_path / "absent.joblib")])
    assert "phishguard train" in str(exc.value)


def test_non_http_url_is_a_clear_error(trained_model):
    with pytest.raises(SystemExit) as exc:
        entrypoint(["check", "javascript:alert(1)", "--model", trained_model])
    assert "http(s)" in str(exc.value)


def test_bad_thresholds(tmp_path):
    with pytest.raises(SystemExit) as exc:
        entrypoint([
            "check", "https://example.com", "--model", str(tmp_path / "x"),
            "--block-threshold", "0.3", "--review-threshold", "0.8",
        ])
    assert "thresholds" in str(exc.value)
