import json
import re
from pathlib import Path

EXTENSION = Path(__file__).resolve().parent.parent / "extension"


def test_manifest_is_valid_mv3():
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["action"]["default_popup"] == "popup.html"
    assert "tabs" in manifest["permissions"]
    assert manifest["host_permissions"] == ["http://127.0.0.1:8090/*"]


def test_scripts_reference_only_the_local_service():
    for name in ("background.js", "popup.js"):
        source = (EXTENSION / name).read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^\s\"'`)]+", source)
        assert urls, name
        assert all(url.startswith("http://127.0.0.1:8090/") for url in urls), urls


def test_popup_has_no_inline_script():
    html = (EXTENSION / "popup.html").read_text(encoding="utf-8")
    assert '<script src="popup.js"></script>' in html
    assert not re.search(r"<script>(?!\s*</script>)", html)


def test_extension_files_exist():
    for name in ("manifest.json", "background.js", "popup.html", "popup.js"):
        assert (EXTENSION / name).is_file(), name
