"""Unit tests for the add-on's ADB updater module."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

PATH = Path(__file__).parents[1] / "nspanel_updater/nspanel_updater.py"
SPEC = spec_from_file_location("nspanel_updater_module", PATH)
updater = module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = updater
SPEC.loader.exec_module(updater)


class SecureSettingsGrantTest(unittest.TestCase):
    def test_grants_secure_settings_and_reports_whether_it_took(self):
        """The grant is advisory: the panel is usable either way.

        `pm grant` is silent about a permission the installed APK does not
        declare, so the only trustworthy answer comes from reading the
        permission back out of dumpsys.
        """
        granted = """    install permissions:
      android.permission.INTERNET: granted=true
      android.permission.WRITE_SECURE_SETTINGS: granted=true"""
        with patch.object(updater, "run") as fake_run, \
                patch.object(updater, "shell", return_value=granted):
            self.assertTrue(updater.grant_secure_settings("192.0.2.7:5555"))
        self.assertIn("pm", fake_run.call_args[0][0])

    def test_reports_a_refused_grant_without_raising(self):
        refused = """    install permissions:
      android.permission.INTERNET: granted=true"""
        with patch.object(updater, "run"), \
                patch.object(updater, "shell", return_value=refused):
            self.assertFalse(updater.grant_secure_settings("192.0.2.7:5555"))

    def test_does_not_mistake_a_denied_permission_for_a_granted_one(self):
        denied = "      android.permission.WRITE_SECURE_SETTINGS: granted=false"
        with patch.object(updater, "run"), \
                patch.object(updater, "shell", return_value=denied):
            self.assertFalse(updater.grant_secure_settings("192.0.2.7:5555"))

    def test_update_reports_the_grant_and_survives_it_failing(self):
        """An update that installs the app is a success either way.

        The permission only decides whether one setting works, so a panel
        that refuses it still gets the new APK — and is told so plainly
        rather than silently keeping an inert setting.
        """
        for granted, expected in ((True, "Advanced display control enabled."),
                                  (False, "could not be granted")):
            with self.subTest(granted=granted):
                self.assertIn(expected, updater.grant_summary(granted))

    def test_restarts_the_app_and_confirms_it_came_back(self):
        """The reason this path exists is a panel that stopped answering.

        So it cannot ask the app whether it restarted — it has to look. A
        pid that is present after the relaunch is the only evidence that
        means anything here.
        """
        with patch.object(updater, "run") as fake_run, \
                patch.object(updater, "shell", side_effect=["", "4242"]):
            self.assertTrue(updater.restart_app("192.0.2.7:5555"))
        commands = " ".join(" ".join(call[0][0]) for call in fake_run.call_args_list)
        self.assertIn("force-stop", commands)
        self.assertIn("dev.hacompanion.panel/.MainActivity", commands)

    def test_reports_a_restart_that_did_not_come_back(self):
        with patch.object(updater, "run"), patch.object(updater, "shell", return_value=""):
            self.assertFalse(updater.restart_app("192.0.2.7:5555"))


    def test_reboots_the_device_rather_than_the_app(self):
        """A reboot is the device, not the process.

        adb reboot returns as soon as the command is accepted, so there is
        nothing to confirm here and nothing to wait for — the panel is on
        its way down and will not answer again for a minute.
        """
        with patch.object(updater, "run") as fake_run:
            updater.reboot_device("192.0.2.7:5555")
        commands = [" ".join(call[0][0]) for call in fake_run.call_args_list]
        self.assertTrue(any(c.endswith("reboot") for c in commands), commands)


if __name__ == "__main__":
    unittest.main()


class LatestReleaseTest(unittest.TestCase):
    """What the newest release is, without fetching the APK to find out.

    A check runs on a timer and only needs to know what is published. The
    download, its digest and the signer check belong to an install, which
    happens once and deliberately — asking GitHub for a hundred megabytes
    every few hours to answer "is there anything new" would be absurd.
    """

    RELEASES = [
        {"draft": True, "prerelease": False, "tag_name": "v9.9.9", "assets": []},
        {"draft": False, "prerelease": True, "tag_name": "v1.3.0-rc.1", "html_url": "u/rc",
         "published_at": "2026-09-10T00:00:00Z", "assets": [
             {"name": "release.json", "browser_download_url": "meta/rc"}]},
        {"draft": False, "prerelease": False, "tag_name": "v1.2.2", "html_url": "u/stable",
         "published_at": "2026-09-07T00:00:00Z", "assets": [
             {"name": "release.json", "browser_download_url": "meta/stable"}]},
    ]

    def metadata(self, version: str, code: int) -> dict:
        return {
            "application_id": "dev.hacompanion.panel", "abi": "arm64-v8a",
            "certificate_sha256": updater.PINNED_CERTIFICATE_SHA256,
            "apk": f"nspanel-companion-{version}-arm64.apk", "sha256": "a" * 64,
            "version": version, "version_code": code,
        }

    def fetch(self, url: str):
        if url.endswith("/releases"):
            return self.RELEASES
        return self.metadata("1.3.0-rc.1", 1030061) if url == "meta/rc" \
            else self.metadata("1.2.2", 1020299)

    def test_the_stable_channel_skips_a_prerelease(self):
        with patch.object(updater, "fetch_json", self.fetch):
            latest = updater.latest_release("owner/repo", "stable")
        self.assertEqual("1.2.2", latest["version"])
        self.assertEqual(1020299, latest["version_code"])
        self.assertEqual("u/stable", latest["url"])

    def test_the_prerelease_channel_takes_whatever_is_newest(self):
        with patch.object(updater, "fetch_json", self.fetch):
            latest = updater.latest_release("owner/repo", "prerelease")
        self.assertEqual("1.3.0-rc.1", latest["version"])

    def test_a_draft_is_never_offered(self):
        with patch.object(updater, "fetch_json", self.fetch):
            for channel in ("stable", "prerelease"):
                self.assertNotEqual("9.9.9", updater.latest_release("owner/repo", channel)["version"])

    def test_a_release_signed_by_someone_else_is_refused(self):
        def fetch(url: str):
            if url.endswith("/releases"):
                return self.RELEASES
            return {**self.metadata("1.2.2", 1020299), "certificate_sha256": "b" * 64}
        with patch.object(updater, "fetch_json", fetch):
            with self.assertRaises(RuntimeError):
                updater.latest_release("owner/repo", "stable")


class DiscoveryReachTest(unittest.TestCase):
    """Which devices discovery is willing to touch.

    A scan used to run `adb connect` against everything with 5555 open, and
    `adb connect` is what raises "Allow USB debugging?" on the device. A
    television left in developer mode was therefore asked for permission
    every time someone looked for panels — and the answer that it is not a
    panel only arrived after the asking.

    Nothing may be contacted over ADB unless it has already been identified
    without it. Two signals do that: the hardware address, which is burned
    in and present before the panel has any software on it at all, and an
    ADB banner that comes back already authorised, which cannot prompt
    because the key is known.
    """

    def test_panel_hardware_is_recognised_by_its_mac_prefix(self):
        self.assertTrue(updater.is_panel_hardware("88:12:ac:00:00:02"))
        self.assertTrue(updater.is_panel_hardware("88:12:AC:00:00:03"))

    def test_other_hardware_is_not(self):
        self.assertFalse(updater.is_panel_hardware("14:3f:a6:00:00:04"))
        self.assertFalse(updater.is_panel_hardware(""))
        self.assertFalse(updater.is_panel_hardware(None))

    def test_a_panel_is_reachable_by_its_mac_even_when_it_has_never_been_paired(self):
        """A factory-fresh panel has no app, no authorisation and nothing to say.

        It is still a panel, and prompting it is the point of the exercise.
        """
        self.assertTrue(updater.may_contact("88:12:ac:00:00:01", "AUTH"))

    def test_an_already_authorised_device_is_reachable_whatever_it_is(self):
        """A CNXN reply means our key is known, so connecting cannot prompt."""
        self.assertTrue(updater.may_contact("14:3f:a6:00:00:04", "CNXN"))

    def test_an_unauthorised_stranger_is_left_alone(self):
        """The television. Asking it anything is the bug."""
        self.assertFalse(updater.may_contact("14:3f:a6:00:00:04", "AUTH"))
        self.assertFalse(updater.may_contact(None, "AUTH"))

    def test_discovery_inspects_only_what_it_may_contact(self):
        seen = []

        def fake_inspect(address):
            seen.append(address)
            # inspect() reports the adb serial, as the real one does.
            return {"address": f"{address}:5555", "classification": "nspanel-companion"}

        with patch.object(updater, "open_port", lambda address: address in {"192.0.2.6", "192.0.2.221"}), \
             patch.object(updater, "mac_address", lambda address: {
                 "192.0.2.6": "88:12:ac:00:00:02", "192.0.2.221": "14:3f:a6:00:00:04",
             }.get(address)), \
             patch.object(updater, "adb_banner", lambda address: ("AUTH", "")), \
             patch.object(updater, "inspect", fake_inspect):
            devices = updater.discover("192.0.2.0/24")

        self.assertEqual(["192.0.2.6"], seen)
        addresses = {device["address"]: device for device in devices}
        self.assertIn("192.0.2.221:5555", addresses)
        self.assertEqual("not-contacted", addresses["192.0.2.221:5555"]["classification"])
        self.assertEqual("14:3f:a6:00:00:04", addresses["192.0.2.221:5555"]["mac"])
        self.assertEqual("88:12:ac:00:00:02", addresses["192.0.2.6:5555"]["mac"])



class RateLimitTest(unittest.TestCase):
    """A GitHub refusal is told apart from any other failure."""

    def error(self, code: int, headers: dict):
        from email.message import Message
        from urllib.error import HTTPError
        message = Message()
        for key, value in headers.items():
            message[key] = value
        return HTTPError("https://api.github.com/x", code, "rate limit exceeded", message, None)

    def test_a_used_up_limit_reports_when_it_comes_back(self):
        error = self.error(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"})
        self.assertEqual(1800000000, updater.rate_limit_reset(error))

    def test_a_403_with_requests_left_is_not_a_rate_limit(self):
        error = self.error(403, {"X-RateLimit-Remaining": "41", "X-RateLimit-Reset": "1800000000"})
        self.assertIsNone(updater.rate_limit_reset(error))

    def test_a_secondary_limit_uses_retry_after(self):
        error = self.error(429, {"Retry-After": "60"})
        self.assertEqual(1060, updater.rate_limit_reset(error, now=1000.0))

    def test_fetch_raises_rate_limited_with_its_reset(self):
        error = self.error(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"})
        with patch.object(updater, "urlopen", side_effect=error):
            with self.assertRaises(updater.RateLimited) as raised:
                updater.fetch_json("https://api.github.com/repos/o/r/releases")
        self.assertEqual(1800000000, raised.exception.reset)
        self.assertIn("limit for this network is used up", str(raised.exception))

    def test_another_refusal_is_its_error_text(self):
        with patch.object(updater, "urlopen", side_effect=self.error(404, {})):
            with self.assertRaises(RuntimeError) as raised:
                updater.fetch_json("https://api.github.com/repos/o/r/releases")
        self.assertNotIsInstance(raised.exception, updater.RateLimited)
        self.assertIn("404", str(raised.exception))

    def test_the_latest_command_exits_3_with_the_reset_for_the_api(self):
        import contextlib
        import io
        import json
        error = self.error(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"})
        out, err = io.StringIO(), io.StringIO()
        with patch.object(updater, "urlopen", side_effect=error), \
                patch.object(sys, "argv", ["nspanel_updater.py", "latest"]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = updater.main()
        self.assertEqual(3, code)
        self.assertEqual({"rate_limited": True, "reset": 1800000000}, json.loads(out.getvalue()))
        self.assertIn("used up", err.getvalue())
