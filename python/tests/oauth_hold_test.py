"""A refused refresh token is not sent again for an hour; a new pairing is used at once."""
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import oauth_client  # noqa: E402


class OAuthHoldTest(unittest.TestCase):
    def test_refused_refresh_holds_only_that_token(self):
        store = MagicMock()
        store.load.return_value = {"access_token": "a", "refresh_token": "old"}
        store.is_expired.return_value = True
        refused = oauth_client.RefreshError("HTTP 400", refresh_class="auth_death", http_status=400)
        with patch.object(oauth_client, "refresh_token", side_effect=refused), patch.object(
            oauth_client, "signal_disconnect_best_effort"
        ):
            with self.assertRaises(oauth_client.RefreshError):
                oauth_client.ensure_fresh_token("http://x", "c", store)
        self.assertTrue(oauth_client.on_hold("old"))
        self.assertFalse(oauth_client.on_hold("new"))
        self.assertFalse(oauth_client.on_hold(None))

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
