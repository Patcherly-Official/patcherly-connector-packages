"""Update intents must name our archive, be strictly newer and carry a valid release signature.

Run:  python connectors/python/tests/self_update_release_signature_test.py
"""

from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from pathlib import Path

_CONNECTOR_DIR = Path(__file__).resolve().parent.parent
if str(_CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(_CONNECTOR_DIR))

from lib.release_signature import ed25519_verify, update_intent_refusal  # noqa: E402
from lib.self_update import apply_archive_update  # noqa: E402

# RFC 8032 test 1 key; signatures over "patcherly-connector-v1\npython\n2.14.0\n" + "ab"*32.
TEST_KEY = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
SIG = "pdgakSuGKTSz7Ic4hyjN+CuYTu86f1xdncai0hGbisqJd/9lNq5eOsGPgV3VKjucV7BftJ5V4Tg3L6EnPJiMAg=="
NODE_SIG = "FibbpSEYEbHzHo7aJ7kuSAxuIAOmh6SfsxDbTzXJvIgU5mdD3xOy7u8wzKj5cgw8D84QI/Uc2Sc98xIMooz9Ag=="


def _intent(**over):
    base = {
        "desired_version": "2.14.0",
        "sha256": "ab" * 32,
        "artifact": "python-connector.tar.gz",
        "reason": "auto",
        "signature": SIG,
    }
    base.update(over)
    return base


def _refusal(intent, current="2.13.15"):
    return update_intent_refusal(
        intent,
        connector_type="python",
        artifact="python-connector.tar.gz",
        current_version=current,
        public_key_b64=TEST_KEY,
    )


class ReleaseSignatureTest(unittest.TestCase):
    def test_rfc8032_vectors(self) -> None:
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(ed25519_verify(pk, b"", sig))
        self.assertFalse(ed25519_verify(pk, b"x", sig))
        pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig2 = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertTrue(ed25519_verify(pk2, b"\x72", sig2))

    def test_signed_newer_release_is_accepted(self) -> None:
        self.assertIsNone(_refusal(_intent()))

    def test_downgrade_and_same_version_are_refused(self) -> None:
        self.assertEqual(_refusal(_intent(), current="2.14.0"), "not_newer")
        self.assertEqual(_refusal(_intent(), current="2.15.1"), "not_newer")

    def test_unsigned_or_tampered_releases_are_refused(self) -> None:
        self.assertEqual(_refusal(_intent(signature="")), "unsigned_release")
        self.assertEqual(_refusal(_intent(sha256="cd" * 32)), "bad_signature")
        self.assertEqual(_refusal(_intent(desired_version="2.14.1")), "bad_signature")
        self.assertEqual(_refusal(_intent(signature=NODE_SIG)), "bad_signature")  # other stack
        self.assertEqual(_refusal(_intent(signature="not base64!")), "bad_signature")

    def test_wrong_artifact_or_version_is_refused(self) -> None:
        self.assertEqual(_refusal(_intent(artifact="nodejs-connector.tar.gz")), "invalid_artifact")
        self.assertEqual(_refusal(_intent(artifact="../python-connector.tar.gz")), "invalid_artifact")
        self.assertEqual(_refusal(_intent(desired_version="latest")), "invalid_version")

    def test_apply_refuses_before_any_download(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="patcherly-upd-"))
        (root / ".patcherly_install_layout").write_text("archive\n", encoding="utf-8")
        ok, reason, version = apply_archive_update(_intent(), current_version="2.14.0", install_root=root)
        self.assertEqual((ok, reason, version), (False, "not_newer", None))
        # Production key: the test signature does not verify, nothing is fetched.
        ok, reason, _ = apply_archive_update(_intent(), current_version="2.13.15", install_root=root)
        self.assertEqual((ok, reason), (False, "bad_signature"))
        self.assertFalse((root / ".patcherly_update_last_attempt").exists())


if __name__ == "__main__":
    unittest.main()
