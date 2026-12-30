import unittest

import hashlib
import hmac
import struct
from unittest.mock import MagicMock, patch

from puresasl import SASLProtocolException, QOP
from puresasl.client import SASLClient
from puresasl.mechanisms import (
    AnonymousMechanism,
    PlainMechanism,
    GSSAPIMechanism,
    DigestMD5Mechanism,
    CramMD5Mechanism,
    ExternalMechanism,
)


class _BaseMechanismTests(unittest.TestCase):
    mechanism_class = AnonymousMechanism
    sasl_kwargs = {}

    def setUp(self):
        self.sasl = SASLClient(
            'localhost', mechanism=self.mechanism_class.name, **self.sasl_kwargs
        )
        self.mechanism = self.sasl._chosen_mech

    def test_init_basic(self, *args):
        sasl = SASLClient(
            'localhost', mechanism=self.mechanism_class.name, **self.sasl_kwargs
        )
        mech = sasl._chosen_mech
        self.assertIs(mech.sasl, sasl)
        self.assertIsInstance(mech, self.mechanism_class)

    def test_process_basic(self, *args):
        self.assertIsInstance(self.sasl.process(b'string'), bytes)
        self.assertIsInstance(self.sasl.process(b'string'), bytes)

    def test_dispose_basic(self, *args):
        self.sasl.dispose()

    def test_wrap_unwrap(self, *args):
        self.assertRaises(NotImplementedError, self.sasl.wrap, 'msg')
        self.assertRaises(NotImplementedError, self.sasl.unwrap, 'msg')

    def test__pick_qop(self, *args):
        self.assertRaises(
            SASLProtocolException, self.sasl._chosen_mech._pick_qop, set()
        )
        self.sasl._chosen_mech._pick_qop(set(QOP.all))


class AnonymousMechanismTest(_BaseMechanismTests):
    mechanism_class = AnonymousMechanism


class PlainTextMechanismTest(_BaseMechanismTests):
    mechanism_class = PlainMechanism
    username = 'user'
    password = 'pass'
    sasl_kwargs = {'username': username, 'password': password}

    def test_process(self):
        for challenge in (None, '', b'asdf', "\U0001f44d"):
            response = self.sasl.process(challenge)
            self.assertEqual(
                response,
                b'\x00'
                + self.username.encode('utf-8')
                + b'\x00'
                + self.password.encode('utf-8'),
            )
            self.assertIsInstance(response, bytes)

    def test_process_with_authorization_id_or_identity(self):
        challenge = "\U0001f44d"
        identity = 'user2'

        # Test that we can pass an identity
        sasl_kwargs = self.sasl_kwargs.copy()
        sasl_kwargs.update({'identity': identity})
        sasl = SASLClient(
            'localhost', mechanism=self.mechanism_class.name, **sasl_kwargs
        )
        response = sasl.process(challenge)
        self.assertEqual(
            response,
            identity.encode('utf-8')
            + b'\x00'
            + self.username.encode('utf-8')
            + b'\x00'
            + self.password.encode('utf-8'),
        )
        self.assertIsInstance(response, bytes)
        self.assertTrue(sasl.complete)

        # Test that the sasl authorization_id has priority over identity
        auth_id = 'user3'
        sasl_kwargs.update({'authorization_id': auth_id})
        sasl = SASLClient(
            'localhost', mechanism=self.mechanism_class.name, **sasl_kwargs
        )
        response = sasl.process(challenge)
        self.assertEqual(
            response,
            auth_id.encode('utf-8')
            + b'\x00'
            + self.username.encode('utf-8')
            + b'\x00'
            + self.password.encode('utf-8'),
        )
        self.assertIsInstance(response, bytes)
        self.assertTrue(sasl.complete)

    def test_wrap_unwrap(self):
        msg = 'msg'
        self.assertIs(self.sasl.wrap(msg), msg)
        self.assertIs(self.sasl.unwrap(msg), msg)


class ExternalMechanismTest(_BaseMechanismTests):
    mechanism_class = ExternalMechanism

    def test_process(self):
        self.assertIs(self.sasl.process(), b'')

    def test_wrap_unwrap(self):
        msg = 'msg'
        self.assertIs(self.sasl.wrap(msg), msg)
        self.assertIs(self.sasl.unwrap(msg), msg)


class GSSAPIMechanismTest(_BaseMechanismTests):
    mechanism_class = GSSAPIMechanism
    service = 'GSSAPI'
    sasl_kwargs = {'service': service}

    def setUp(self):
        self.patcher = patch('puresasl.mechanisms.spnego.client')
        self.mock_spnego_client = self.patcher.start()
        self.mock_client = MagicMock()
        self.mock_spnego_client.return_value = self.mock_client
        self.mock_client.complete = False
        self.mock_client.client_principal = None
        self.mock_client.step.return_value = b'token'
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self.patcher.stop()

    def test_wrap_unwrap(self):
        # bypassing process setup by setting qop directly
        self.mechanism.qop = QOP.AUTH
        msg = b'msg'
        self.assertIs(self.sasl.wrap(msg), msg)
        self.assertIs(self.sasl.unwrap(msg), msg)

        wrapped_data = b'wrapped response'
        unwrapped_data = b'unwrapped response'

        for qop in (QOP.AUTH_INT, QOP.AUTH_CONF):
            self.mechanism.qop = qop
            encrypt = qop == QOP.AUTH_CONF

            self.mock_client.wrap.return_value = MagicMock(
                data=wrapped_data, encrypted=encrypt
            )
            self.mock_client.unwrap.return_value = MagicMock(
                data=unwrapped_data, encrypted=encrypt
            )

            self.assertEqual(self.sasl.wrap(msg), wrapped_data)
            self.mock_client.wrap.assert_called_with(msg, encrypt=encrypt)

            self.assertEqual(self.sasl.unwrap(msg), unwrapped_data)
            self.mock_client.unwrap.assert_called_with(msg)

            if qop == QOP.AUTH_CONF:
                self.mock_client.unwrap.return_value = MagicMock(
                    data=unwrapped_data, encrypted=False
                )
                self.assertRaises(Exception, self.sasl.unwrap, msg)

    def test_process_no_user(self):
        # initial step without challenge
        self.mock_client.step.return_value = b'step1_token'
        self.assertEqual(self.sasl.process(), b'step1_token')
        self.assertTrue(self.mechanism._have_negotiated_details)

        # subsequent step before context is complete
        msg = b'challenge'
        self.mock_client.complete = False
        self.mock_client.step.return_value = b'step2_token'
        self.assertEqual(self.sasl.process(msg), b'step2_token')

        # context completes
        self.mock_client.complete = True
        self.mock_client.step.return_value = None
        self.mock_client.client_principal = 'testuser@REALM'
        self.assertEqual(self.sasl.process(msg), b'')
        self.assertEqual(self.mechanism.user, 'testuser@REALM')

    def test_process_qop(self):
        self.mechanism._have_negotiated_details = True
        self.mechanism.user = 'user'
        msg = b'msg'

        # invalid response length for QOP negotiation (must be 4 bytes)
        self.mock_client.unwrap.return_value = MagicMock(data=b'invalid')
        self.assertRaises(SASLProtocolException, self.sasl.process, msg)

        max_len = 100
        self.assertLess(max_len, self.sasl.max_buffer)
        for i, qop in QOP.bit_map.items():
            qop_bytes = struct.pack('!I', i << 24 | max_len)
            self.mock_client.unwrap.return_value = MagicMock(data=qop_bytes)
            wrapped_response = b'wrapped_qop_response'
            self.mock_client.wrap.return_value = MagicMock(data=wrapped_response)

            self.mechanism.complete = False
            self.assertEqual(self.sasl.process(msg), wrapped_response)
            self.assertTrue(self.mechanism.complete)
            self.assertEqual(self.mechanism.qop, qop)
            self.assertEqual(self.mechanism.max_buffer, max_len)

            args = self.mock_client.wrap.call_args[0]
            out_data = args[0]
            self.assertEqual(out_data[:4], qop_bytes)
            self.assertEqual(
                out_data[4:],
                self.mechanism.user.encode('utf-8')
                if isinstance(self.mechanism.user, str)
                else self.mechanism.user,
            )
            self.assertEqual(self.mock_client.wrap.call_args[1].get('encrypt'), False)

    def test_dispose_basic(self, *args):
        self.sasl.dispose()
        self.mock_client.reset.assert_called_once()


class CramMD5MechanismTest(_BaseMechanismTests):
    mechanism_class = CramMD5Mechanism
    username = 'user'
    password = 'pass'
    sasl_kwargs = {'username': username, 'password': password}

    def test_process(self):
        self.assertIsNone(self.sasl.process(None))
        challenge = b'msg'
        hash = hmac.HMAC(key=self.password.encode('utf-8'), digestmod=hashlib.md5)
        hash.update(challenge)
        response = self.sasl.process(challenge)
        self.assertIn(self.username.encode('utf-8'), response)
        self.assertIn(hash.hexdigest().encode('utf-8'), response)
        self.assertIsInstance(response, bytes)
        self.assertTrue(self.sasl.complete)

    def test_wrap_unwrap(self):
        msg = 'msg'
        self.assertIs(self.sasl.wrap(msg), msg)
        self.assertIs(self.sasl.unwrap(msg), msg)


class DigestMD5MechanismTest(_BaseMechanismTests):
    mechanism_class = DigestMD5Mechanism
    username = 'user'
    password = 'pass'
    sasl_kwargs = {'username': username, 'password': password}

    def test_wrap_unwrap(self):
        msg = 'msg'
        self.assertIs(self.sasl.wrap(msg), msg)
        self.assertIs(self.sasl.unwrap(msg), msg)

    def test_process_basic(self, *args):
        pass

    def test_process(self):
        testChallenge = (
            b'nonce="rmD6R8aMYVWH+/ih9HGBr3xNGAR6o2DUxpKlgDz6gUQ=",r'
            b'ealm="example.org",qop="auth,auth-int,auth-conf",cipher="rc4-40,rc'
            b'4-56,rc4,des,3des",maxbuf=65536,charset=utf-8,algorithm=md5-sess'
        )
        self.sasl.process(testChallenge)

    def test_process_server_answer(self):
        sasl_kwargs = {'username': "chris", 'password': "secret"}
        sasl = SASLClient(
            'elwood.innosoft.com',
            service="imap",
            mechanism=self.mechanism_class.name,
            mutual_auth=True,
            **sasl_kwargs,
        )
        testChallenge = (
            b'utf-8,username="chris",realm="elwood.innosoft.com",'
            b'nonce="OA6MG9tEQGm2hh",nc=00000001,cnonce="OA6MHXh6VqTrRk",'
            b'digest-uri="imap/elwood.innosoft.com",'
            b'response=d388dad90d4bbd760a152321f2143af7,qop=auth'
        )
        sasl.process(testChallenge)
        # cnonce is generated randomly so we have to set it so
        # we assert the expected value
        sasl._chosen_mech.cnonce = b"OA6MHXh6VqTrRk"

        serverResponse = b'rspauth=ea40f60335c427b5527b84dbabcdfffd'
        sasl.process(serverResponse)

    def test__pick_qop(self):
        # _pick_qop is called by process for DigestMD5
        # assert that it chose the only supported mech
        self.assertEqual(self.sasl.qop, QOP.AUTH)
