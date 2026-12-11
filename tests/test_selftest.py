"""Self-test helpers that run without a RADIUS server."""

from nac import selftest

EAPOL_OUTPUT = """
RADIUS message: code=11 (Access-Challenge) identifier=7 length=90
   Attribute 1 (User-Name) length=20
      Value: 'anonymous@nac.test'
RADIUS message: code=2 (Access-Accept) identifier=8 length=200
   Attribute 80 (Message-Authenticator) length=18
      Value: 39ea0fb925926c3c4f13429865f4b7cf
   Attribute 1 (User-Name) length=7
      Value: 'carol'
   Attribute 27 (Session-Timeout) length=6
      Value: 60
EAPOL: Successfully fetched key (len=32)
"""


def test_accept_user_names_reads_the_accept_only():
    assert selftest.accept_user_names(EAPOL_OUTPUT) == ["carol"]


def test_accept_user_names_sees_a_leaked_anonymous_name():
    leaked = EAPOL_OUTPUT.replace("   Attribute 1 (User-Name) length=7",
                                  "   Attribute 1 (User-Name) length=20\n      Value: 'anonymous@nac.test'\n"
                                  "   Attribute 1 (User-Name) length=7")
    assert selftest.accept_user_names(leaked) == ["anonymous@nac.test", "carol"]


def test_accept_user_names_without_accept():
    assert selftest.accept_user_names("RADIUS message: code=3 (Access-Reject)") == []
