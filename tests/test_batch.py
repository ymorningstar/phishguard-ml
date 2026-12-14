import io
import json

import pytest

from phishguard.cli import entrypoint

LIST_TEXT = """\
# links found in a newsletter draft
https://paypa1.com/login
https://support.apple.com/account/security

javascript:alert(1)
"""


@pytest.fixture(scope="module")
def trained_model(tmp_path_factory):
    path = tmp_path_factory.mktemp("batch-model") / "m.joblib"
    assert entrypoint(["train", "--rows", "800", "--seed", "5", "--model", str(path)]) == 0
    return str(path)


@pytest.fixture()
def url_file(tmp_path):
    path = tmp_path / "urls.txt"
    path.write_text(LIST_TEXT, encoding="utf-8")
    return str(path)


def test_batch_text_summary(trained_model, url_file, capsys):
    code = entrypoint(["batch", "--input", url_file, "--model", trained_model])
    out = capsys.readouterr().out
    assert code == 2
    assert "BLOCK" in out and "ALLOW" in out
    assert "1 blocked" in out
    assert "1 skipped" in out
    assert "legitimate domain: paypal.com" in out


def test_batch_ndjson(trained_model, url_file, capsys):
    code = entrypoint([
        "batch", "--input", url_file, "--format", "ndjson", "--model", trained_model,
    ])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert code == 2
    assert len(lines) == 2
    assert [row["decision"] for row in lines] == ["block", "allow"]


def test_batch_sarif(trained_model, url_file, capsys):
    code = entrypoint([
        "batch", "--input", url_file, "--format", "sarif", "--model", trained_model,
    ])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "phishguard"
    assert len(run["results"]) == 1
    finding = run["results"][0]
    assert finding["ruleId"] == "PHISH001"
    assert finding["level"] == "error"
    assert finding["properties"]["suggestedDomain"] == "paypal.com"


def test_batch_reads_stdin(trained_model, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("https://аpple.com/verify\n"))
    code = entrypoint(["batch", "--input", "-", "--format", "ndjson", "--model", trained_model])
    row = json.loads(capsys.readouterr().out)
    assert code == 2
    assert row["decision"] == "block"


def test_batch_respects_limit(trained_model, tmp_path, capsys):
    path = tmp_path / "many.txt"
    path.write_text("\n".join(f"https://example{i}.com" for i in range(10)), encoding="utf-8")
    entrypoint([
        "batch", "--input", str(path), "--format", "ndjson", "--limit", "3",
        "--model", trained_model,
    ])
    assert len(capsys.readouterr().out.splitlines()) == 3


def test_batch_empty_input_is_an_error(trained_model, tmp_path):
    path = tmp_path / "empty.txt"
    path.write_text("# nothing here\n\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        entrypoint(["batch", "--input", str(path), "--model", trained_model])
    assert "no URLs" in str(exc.value)
