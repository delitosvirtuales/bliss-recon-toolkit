import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["BLISS_HOME"] = tempfile.mkdtemp()

from bliss import cli, common, config, discord, extras, hints, report, severity  # noqa: E402

HOOK = "https://discord.com/api/webhooks/123/abc-DEF_1"


def quiet(func, *args, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        func(*args, **kwargs)
    return out.getvalue()


class Tests(unittest.TestCase):
    def test_host(self):
        self.assertEqual(common._host("https://a.test:8/x"), "a.test")

    def test_webhook_validation_and_hiding(self):
        for bad in ("http://discord.com/api/webhooks/1/a", "https://evil.test/api/webhooks/1/a"):
            with self.assertRaises(ValueError):
                config.set_value("discord_webhook", bad)
        config.set_value("discord_webhook", HOOK)
        self.assertEqual(config.load()["discord_webhook"], HOOK)
        self.assertNotIn("abc-DEF", quiet(cli.main, ["config"]))
        self.assertEqual(config.SETTINGS_FILE.stat().st_mode & 0o777, 0o600)

    def test_reports(self):
        sections = [("Prueba ñ", "a (b) \\ c\n```\n" + "x\n" * 200)]
        for fmt in ("md", "pdf", "json"):
            path = report.save("../../x y", sections, fmt, tempfile.mkdtemp())
            self.assertNotIn("/", path.name)
            self.assertGreater(path.stat().st_size, 50)
        self.assertTrue(report.to_pdf("a.test", sections).startswith(b"%PDF"))

    def test_severity_and_hints(self):
        self.assertEqual(severity.level("[!] CRITICO: permite credenciales"), "critico")
        self.assertEqual(severity.level("[FALTA] X-Frame-Options"), "aviso")
        self.assertEqual(severity.level("[OK] bien"), "ok")
        self.assertTrue(hints.hints_for("[!] NoResolverConfiguration: x"))
        self.assertFalse(hints.hints_for("[OK] todo bien"))

    def test_discord_send(self):
        path = Path(tempfile.mkdtemp()) / "r.md"
        path.write_text("ok")
        with mock.patch.object(discord.requests, "post") as post:
            post.return_value.status_code = 204
            self.assertIn("enviado", quiet(discord.send, HOOK, path, "@everyone"))
            self.assertIn('"parse": []', post.call_args.kwargs["data"]["payload_json"])

    def test_spoofing(self):
        records = {"a.test": ["v=spf1 -all"], "_dmarc.a.test": ["v=DMARC1; p=none"]}
        with mock.patch.object(extras, "_txt", side_effect=records.get), \
                mock.patch.object(extras, "dns", True):
            self.assertIn("RIESGO", quiet(extras.email_spoofing, "a.test"))

    def test_third_parties(self):
        page = mock.Mock(url="https://www.a.test/", text=(
            '<script src="//cdn.other.test/x.js"></script><img src="/local.png">'
            '<script src="https://static.a.test/y.js"></script>'))
        self.assertEqual(extras._third_parties(page), [("cdn.other.test", "script", False)])

    def test_changes(self):
        with mock.patch.object(extras, "_snapshot", side_effect=[{"IP": 1}, {"IP": 2}]):
            self.assertIn("Primera", quiet(extras.changes, "a.test"))
            self.assertIn("[!] IP", quiet(extras.changes, "a.test"))

    def test_lookalikes_variants(self):
        variants = extras._variants("google.com")
        self.assertIn("gogle.com", variants)
        self.assertNotIn("google.com", variants)

    def test_menu_search_and_exit(self):
        config.set_value("actualizaciones", "no")
        with mock.patch("builtins.input", side_effect=["cookie", "", "?1", "", "0"]):
            out = quiet(cli.interactive)
        self.assertIn("Flags Secure", out)


if __name__ == "__main__":
    unittest.main()
