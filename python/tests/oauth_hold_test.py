"""The API says stop: no more calls, also after a restart, until the site is paired again."""
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import oauth_client  # noqa: E402


class OAuthHoldTest(unittest.TestCase):
    def _refused(self, body):
        """One refused refresh. Returns the saved file, and whether the API was told about it."""
        oauth_client._held.clear()
        saved = {"access_token": "a", "refresh_token": "old"}
        store = MagicMock()
        store.load.side_effect = lambda: dict(saved)
        store.save.side_effect = saved.update
        store.is_expired.return_value = True
        refused = oauth_client.RefreshError("HTTP 400", refresh_class="auth_death", http_status=400, body=body)
        with patch.object(oauth_client, "refresh_token", side_effect=refused) as call, patch.object(
            oauth_client, "signal_disconnect_best_effort"
        ) as told:
            with self.assertRaises(oauth_client.RefreshError):
                oauth_client.ensure_fresh_token("http://x", "c", store)
            with self.assertRaisesRegex(RuntimeError, "stopped"):
                oauth_client.ensure_fresh_token("http://x", "c", store)
            self.assertEqual(call.call_count, 1)
        return saved, told.called

    def test_disconnected_site_stays_stopped_after_a_restart(self):
        saved, told = self._refused({"error_description": "site_disabled", "resume": "pairing"})
        oauth_client._held.clear()
        self.assertTrue(oauth_client.on_hold(saved))
        self.assertFalse(told)

    def test_disabled_site_is_checked_again_after_a_restart(self):
        saved, told = self._refused({"error_description": "site_disabled", "resume": "enable"})
        self.assertTrue(oauth_client.on_hold(saved))
        self.assertFalse(oauth_client.on_hold({"refresh_token": "new"}))
        oauth_client._held.clear()
        self.assertFalse(oauth_client.on_hold(saved))
        self.assertFalse(told)

    def test_other_refusals_are_reported(self):
        self.assertTrue(self._refused({"error": "invalid_grant", "resume": "pairing"})[1])
        self.assertFalse(oauth_client.on_hold({}))

    def test_answer_about_an_older_token_keeps_the_new_pairing(self):
        store = MagicMock()
        store.load.return_value = {"refresh_token": "new"}
        oauth_client.stop_calls(store, "old", "pairing")
        store.save.assert_not_called()

    def test_tries_follow_the_number_sent_with_the_token(self):
        down = oauth_client.RefreshError("HTTP 503", refresh_class="transient", http_status=503)
        for sent, expected in ((1, 1), (4, 4), (50, 5), (None, 3), ("x", 3)):
            store = MagicMock()
            store.load.return_value = {"refresh_token": "r", "local_refresh_retries": sent}
            store.is_expired.return_value = True
            with patch.object(oauth_client, "refresh_token", side_effect=down) as call, patch.object(
                oauth_client, "signal_soft_hold_best_effort"
            ), patch.object(oauth_client.time, "sleep"):
                with self.assertRaises(oauth_client.RefreshError):
                    oauth_client.ensure_fresh_token("http://x", "c", store)
            self.assertEqual(call.call_count, expected, sent)


if __name__ == "__main__":
    unittest.main()
