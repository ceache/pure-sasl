#!/usr/bin/env python3
"""GNU SASL (libgsasl) integration test server for pure-sasl.

Drives libgsasl.so directly via ctypes so all six mechanisms implemented by
pure-sasl (ANONYMOUS, PLAIN, EXTERNAL, CRAM-MD5, DIGEST-MD5, GSSAPI) are
validated non-interactively with deterministic server callbacks, plus RFC 4752
GSSAPI QOP (auth, auth-int, auth-conf) wrap/unwrap support.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import os
import socket
import ssl
import struct
import sys
import threading

# ---- libgsasl constants (from <gsasl.h>) -----------------------------------
GSASL_OK = 0
GSASL_NEEDS_MORE = 1
GSASL_AUTHENTICATION_ERROR = 31
GSASL_INTEGRITY_ERROR = 33
GSASL_GSSAPI_UNSUPPORTED_PROTECTION_ERROR = 45
GSASL_NO_CALLBACK = 51

GSASL_AUTHID = 1
GSASL_AUTHZID = 2
GSASL_PASSWORD = 3
GSASL_ANONYMOUS_TOKEN = 4
GSASL_SERVICE = 5
GSASL_HOSTNAME = 6
GSASL_GSSAPI_DISPLAY_NAME = 7
GSASL_REALM = 11
GSASL_QOPS = 13
GSASL_QOP = 14

GSASL_VALIDATE_SIMPLE = 500
GSASL_VALIDATE_EXTERNAL = 501
GSASL_VALIDATE_ANONYMOUS = 502
GSASL_VALIDATE_GSSAPI = 503

GSASL_QOP_AUTH = 1
GSASL_QOP_AUTH_INT = 2
GSASL_QOP_AUTH_CONF = 4

# ---- Server test credentials -----------------------------------------------
VALID_USERS = {
    "sasluser": "saslpass",
    "user\u00e4": "pass\u00e4",
}
VALID_AUTHZIDS = {
    "",
    "sasluser",
    "user\u00e4",
    "authorized_user",
    "sasluser@EXAMPLE.ORG",
}
DEFAULT_SERVICE = os.environ.get("GSASL_SERVICE_NAME", "gsasl")
DEFAULT_HOSTNAME = os.environ.get("GSASL_SERVER_HOSTNAME", "127.0.0.1")
DEFAULT_REALM = os.environ.get("GSASL_SERVER_REALM", "EXAMPLE.ORG")


def _load_libgsasl() -> ctypes.CDLL:
    for candidate in (
        ctypes.util.find_library("gsasl"),
        "libgsasl.so.18",
        "libgsasl.so",
    ):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate)
            break
        except OSError:
            continue
    else:
        raise RuntimeError("Unable to load libgsasl shared library")

    lib.gsasl_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    lib.gsasl_init.restype = ctypes.c_int

    lib.gsasl_done.argtypes = [ctypes.c_void_p]
    lib.gsasl_done.restype = None

    lib.gsasl_server_mechlist.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gsasl_server_mechlist.restype = ctypes.c_int

    lib.gsasl_server_start.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gsasl_server_start.restype = ctypes.c_int

    lib.gsasl_step.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.gsasl_step.restype = ctypes.c_int

    lib.gsasl_encode.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.gsasl_encode.restype = ctypes.c_int

    lib.gsasl_decode.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.gsasl_decode.restype = ctypes.c_int

    lib.gsasl_finish.argtypes = [ctypes.c_void_p]
    lib.gsasl_finish.restype = None

    lib.gsasl_free.argtypes = [ctypes.c_void_p]
    lib.gsasl_free.restype = None

    lib.gsasl_property_set.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_char_p,
    ]
    lib.gsasl_property_set.restype = ctypes.c_int

    lib.gsasl_property_set_raw.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.gsasl_property_set_raw.restype = ctypes.c_int

    lib.gsasl_property_fast.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.gsasl_property_fast.restype = ctypes.c_char_p

    lib.gsasl_strerror_name.argtypes = [ctypes.c_int]
    lib.gsasl_strerror_name.restype = ctypes.c_char_p

    lib.gsasl_callback_set.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.gsasl_callback_set.restype = None

    lib.gsasl_callback.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.gsasl_callback.restype = ctypes.c_int

    return lib


class gss_buffer_desc(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_size_t),
        ("value", ctypes.c_void_p),
    ]


def _load_libgssapi() -> ctypes.CDLL:
    for candidate in (
        ctypes.util.find_library("gssapi_krb5"),
        "libgssapi_krb5.so.2",
        "libgssapi_krb5.so",
    ):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate)
            break
        except OSError:
            continue
    else:
        raise RuntimeError("Unable to load libgssapi_krb5 shared library")

    lib.gss_import_name.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(gss_buffer_desc),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gss_import_name.restype = ctypes.c_uint32

    lib.gss_release_name.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gss_release_name.restype = ctypes.c_uint32

    lib.gss_acquire_cred.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.gss_acquire_cred.restype = ctypes.c_uint32

    lib.gss_release_cred.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gss_release_cred.restype = ctypes.c_uint32

    lib.gss_accept_sec_context.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(gss_buffer_desc),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(gss_buffer_desc),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gss_accept_sec_context.restype = ctypes.c_uint32

    lib.gss_delete_sec_context.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    lib.gss_delete_sec_context.restype = ctypes.c_uint32

    lib.gss_wrap.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.POINTER(gss_buffer_desc),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(gss_buffer_desc),
    ]
    lib.gss_wrap.restype = ctypes.c_uint32

    lib.gss_unwrap.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.POINTER(gss_buffer_desc),
        ctypes.POINTER(gss_buffer_desc),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.gss_unwrap.restype = ctypes.c_uint32

    lib.gss_display_name.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
        ctypes.POINTER(gss_buffer_desc),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.gss_display_name.restype = ctypes.c_uint32

    lib.gss_release_buffer.argtypes = [
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(gss_buffer_desc),
    ]
    lib.gss_release_buffer.restype = ctypes.c_uint32

    return lib


LIBGSASL = _load_libgsasl()
LIBGSS = _load_libgssapi()

GSS_S_COMPLETE = 0
GSS_S_CONTINUE_NEEDED = 1
GSS_C_ACCEPT = 2

CALLBACK_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int
)

# Map sctx address -> connection context dict so callbacks know TLS peer info
_SESSION_CONTEXT: dict[int, dict[str, object]] = {}
_SESSION_LOCK = threading.Lock()


def _prop_str(sctx: int, prop: int) -> str:
    raw = LIBGSASL.gsasl_property_fast(sctx, prop)
    if not raw:
        return ""
    return raw.decode("utf-8", errors="replace")


@CALLBACK_FUNC
def _gsasl_callback(ctx: int, sctx: int, prop: int) -> int:
    with _SESSION_LOCK:
        conn_info = _SESSION_CONTEXT.get(sctx, {})
    hostname = str(conn_info.get("hostname") or DEFAULT_HOSTNAME)
    service = str(conn_info.get("service") or DEFAULT_SERVICE)

    if prop == GSASL_SERVICE:
        LIBGSASL.gsasl_property_set(sctx, GSASL_SERVICE, service.encode("utf-8"))
        return GSASL_OK

    if prop == GSASL_HOSTNAME:
        LIBGSASL.gsasl_property_set(sctx, GSASL_HOSTNAME, hostname.encode("utf-8"))
        return GSASL_OK

    if prop == GSASL_REALM:
        LIBGSASL.gsasl_property_set(sctx, GSASL_REALM, DEFAULT_REALM.encode("utf-8"))
        return GSASL_OK

    if prop == GSASL_QOPS:
        qops_str = str(conn_info.get("digest_qops") or "qop-auth")
        LIBGSASL.gsasl_property_set(sctx, GSASL_QOPS, qops_str.encode("utf-8"))
        return GSASL_OK

    if prop == GSASL_PASSWORD:
        authid = _prop_str(sctx, GSASL_AUTHID)
        authzid = _prop_str(sctx, GSASL_AUTHZID)
        if authzid and authzid != authid and authzid not in VALID_AUTHZIDS:
            return GSASL_AUTHENTICATION_ERROR
        expected = VALID_USERS.get(authid)
        if expected is None:
            return GSASL_AUTHENTICATION_ERROR
        LIBGSASL.gsasl_property_set(sctx, GSASL_PASSWORD, expected.encode("utf-8"))
        return GSASL_OK

    if prop == GSASL_VALIDATE_SIMPLE:
        authid = _prop_str(sctx, GSASL_AUTHID)
        password = _prop_str(sctx, GSASL_PASSWORD)
        authzid = _prop_str(sctx, GSASL_AUTHZID)
        if authzid and authzid != authid and authzid not in VALID_AUTHZIDS:
            return GSASL_AUTHENTICATION_ERROR
        expected = VALID_USERS.get(authid)
        if expected is not None and password == expected:
            return GSASL_OK
        return GSASL_AUTHENTICATION_ERROR

    if prop == GSASL_VALIDATE_ANONYMOUS:
        token = _prop_str(sctx, GSASL_ANONYMOUS_TOKEN)
        return GSASL_OK if token else GSASL_AUTHENTICATION_ERROR

    if prop == GSASL_VALIDATE_EXTERNAL:
        tls_active = bool(conn_info.get("tls", False))
        peer_cn = str(conn_info.get("peer_cn") or "")
        authzid = _prop_str(sctx, GSASL_AUTHZID)
        if not tls_active or not peer_cn:
            return GSASL_AUTHENTICATION_ERROR
        if authzid and authzid != peer_cn and authzid not in VALID_AUTHZIDS:
            return GSASL_AUTHENTICATION_ERROR
        return GSASL_OK

    if prop == GSASL_VALIDATE_GSSAPI:
        display_name = _prop_str(sctx, GSASL_GSSAPI_DISPLAY_NAME)
        authzid = _prop_str(sctx, GSASL_AUTHZID)
        if not display_name:
            return GSASL_AUTHENTICATION_ERROR
        if authzid and authzid != display_name and authzid not in VALID_AUTHZIDS:
            return GSASL_AUTHENTICATION_ERROR
        return GSASL_OK

    return GSASL_NO_CALLBACK


class _GssapiCustomSession:
    """RFC 4752 GSSAPI server session supporting QOP auth, auth-int, auth-conf.

    Used when the test requests QOP bitmasks including auth-int (2) or
    auth-conf (4), since libgsasl's built-in server_gssapi.c hardcodes
    GSASL_QOP_AUTH (1) only and omits gsasl_encode/gsasl_decode for GSSAPI.
    Still invokes libgsasl's GSASL_VALIDATE_GSSAPI callback on sctx for
    consistent authorization validation.
    """

    def __init__(self, sctx: int, qop_mask: int) -> None:
        self.sctx = sctx
        self.qop_mask = qop_mask
        self.negotiated_qop = GSASL_QOP_AUTH
        self.step_num = 0
        self.context = ctypes.c_void_p(None)
        self.client_name = ctypes.c_void_p(None)
        self.cred = ctypes.c_void_p(None)

        minor = ctypes.c_uint32(0)
        maj = LIBGSS.gss_acquire_cred(
            ctypes.byref(minor),
            None,
            0,
            None,
            GSS_C_ACCEPT,
            ctypes.byref(self.cred),
            None,
            None,
        )
        if maj != GSS_S_COMPLETE:
            raise RuntimeError(f"gss_acquire_cred failed: maj={maj} min={minor.value}")

    def step(self, data: bytes | None) -> tuple[int, bytes]:
        if data is None:
            return GSASL_NEEDS_MORE, b""

        minor = ctypes.c_uint32(0)
        if self.step_num == 0:
            in_buf = gss_buffer_desc(
                len(data),
                ctypes.cast(
                    ctypes.create_string_buffer(data, len(data)), ctypes.c_void_p
                )
                if data
                else None,
            )
            out_buf = gss_buffer_desc(0, None)
            mech_type = ctypes.c_void_p(None)
            ret_flags = ctypes.c_uint32(0)
            maj = LIBGSS.gss_accept_sec_context(
                ctypes.byref(minor),
                ctypes.byref(self.context),
                self.cred,
                ctypes.byref(in_buf),
                None,
                ctypes.byref(self.client_name),
                ctypes.byref(mech_type),
                ctypes.byref(out_buf),
                ctypes.byref(ret_flags),
                None,
                None,
            )
            if maj not in (GSS_S_COMPLETE, GSS_S_CONTINUE_NEEDED):
                return GSASL_AUTHENTICATION_ERROR, b""

            token = b""
            if out_buf.length > 0 and out_buf.value:
                token = ctypes.string_at(out_buf.value, out_buf.length)
                LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(out_buf))

            if maj == GSS_S_COMPLETE:
                self.step_num = 1
                if token:
                    return GSASL_NEEDS_MORE, token
                return self._build_qop_challenge()
            return GSASL_NEEDS_MORE, token

        if self.step_num == 1:
            return self._build_qop_challenge()

        if self.step_num == 2:
            raw_buf = ctypes.create_string_buffer(data, len(data))
            in_buf = gss_buffer_desc(len(data), ctypes.cast(raw_buf, ctypes.c_void_p))
            out_buf = gss_buffer_desc(0, None)
            maj = LIBGSS.gss_unwrap(
                ctypes.byref(minor),
                self.context,
                ctypes.byref(in_buf),
                ctypes.byref(out_buf),
                None,
                None,
            )
            if maj != GSS_S_COMPLETE:
                return GSASL_AUTHENTICATION_ERROR, b""

            unwrapped = (
                ctypes.string_at(out_buf.value, out_buf.length)
                if out_buf.length and out_buf.value
                else b""
            )
            LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(out_buf))
            if len(unwrapped) < 4:
                return GSASL_AUTHENTICATION_ERROR, b""

            client_qop = unwrapped[0]
            if (client_qop & self.qop_mask) == 0:
                return GSASL_GSSAPI_UNSUPPORTED_PROTECTION_ERROR, b""
            self.negotiated_qop = client_qop

            authzid = unwrapped[4:]
            if authzid:
                LIBGSASL.gsasl_property_set_raw(
                    self.sctx, GSASL_AUTHZID, authzid, len(authzid)
                )
            else:
                LIBGSASL.gsasl_property_set(self.sctx, GSASL_AUTHZID, None)

            disp_buf = gss_buffer_desc(0, None)
            mech_oid = ctypes.c_void_p(None)
            maj = LIBGSS.gss_display_name(
                ctypes.byref(minor),
                self.client_name,
                ctypes.byref(disp_buf),
                ctypes.byref(mech_oid),
            )
            if maj != GSS_S_COMPLETE:
                return GSASL_AUTHENTICATION_ERROR, b""
            disp_bytes = ctypes.string_at(disp_buf.value, disp_buf.length)
            LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(disp_buf))
            LIBGSASL.gsasl_property_set_raw(
                self.sctx, GSASL_GSSAPI_DISPLAY_NAME, disp_bytes, len(disp_bytes)
            )

            self.step_num = 3
            rc = LIBGSASL.gsasl_callback(None, self.sctx, GSASL_VALIDATE_GSSAPI)
            return rc, b""

        return GSASL_AUTHENTICATION_ERROR, b""

    def _build_qop_challenge(self) -> tuple[int, bytes]:
        minor = ctypes.c_uint32(0)
        word = (self.qop_mask << 24) | 0xFFFFFF
        payload = struct.pack("!I", word)
        raw_buf = ctypes.create_string_buffer(payload, 4)
        in_buf = gss_buffer_desc(4, ctypes.cast(raw_buf, ctypes.c_void_p))
        out_buf = gss_buffer_desc(0, None)
        maj = LIBGSS.gss_wrap(
            ctypes.byref(minor),
            self.context,
            0,
            0,
            ctypes.byref(in_buf),
            None,
            ctypes.byref(out_buf),
        )
        if maj != GSS_S_COMPLETE:
            return GSASL_AUTHENTICATION_ERROR, b""
        wrapped = ctypes.string_at(out_buf.value, out_buf.length)
        LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(out_buf))
        self.step_num = 2
        return GSASL_NEEDS_MORE, wrapped

    def unwrap(self, incoming: bytes) -> bytes:
        if self.negotiated_qop == GSASL_QOP_AUTH:
            return incoming
        minor = ctypes.c_uint32(0)
        raw_buf = ctypes.create_string_buffer(incoming, len(incoming))
        in_buf = gss_buffer_desc(len(incoming), ctypes.cast(raw_buf, ctypes.c_void_p))
        out_buf = gss_buffer_desc(0, None)
        conf_state = ctypes.c_int(0)
        maj = LIBGSS.gss_unwrap(
            ctypes.byref(minor),
            self.context,
            ctypes.byref(in_buf),
            ctypes.byref(out_buf),
            ctypes.byref(conf_state),
            None,
        )
        if maj != GSS_S_COMPLETE:
            raise RuntimeError(f"gss_unwrap failed: {maj}")
        data = ctypes.string_at(out_buf.value, out_buf.length)
        LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(out_buf))
        return data

    def wrap(self, outgoing: bytes, force_conf: int | None = None) -> bytes:
        if self.negotiated_qop == GSASL_QOP_AUTH:
            return outgoing
        minor = ctypes.c_uint32(0)
        conf_req = (
            force_conf
            if force_conf is not None
            else (1 if self.negotiated_qop == GSASL_QOP_AUTH_CONF else 0)
        )
        raw_buf = ctypes.create_string_buffer(outgoing, len(outgoing))
        in_buf = gss_buffer_desc(len(outgoing), ctypes.cast(raw_buf, ctypes.c_void_p))
        out_buf = gss_buffer_desc(0, None)
        maj = LIBGSS.gss_wrap(
            ctypes.byref(minor),
            self.context,
            conf_req,
            0,
            ctypes.byref(in_buf),
            None,
            ctypes.byref(out_buf),
        )
        if maj != GSS_S_COMPLETE:
            raise RuntimeError(f"gss_wrap failed: {maj}")
        data = ctypes.string_at(out_buf.value, out_buf.length)
        LIBGSS.gss_release_buffer(ctypes.byref(minor), ctypes.byref(out_buf))
        return data

    def close(self) -> None:
        minor = ctypes.c_uint32(0)
        if self.context.value:
            LIBGSS.gss_delete_sec_context(
                ctypes.byref(minor), ctypes.byref(self.context), None
            )
        if self.client_name.value:
            LIBGSS.gss_release_name(ctypes.byref(minor), ctypes.byref(self.client_name))
        if self.cred.value:
            LIBGSS.gss_release_cred(ctypes.byref(minor), ctypes.byref(self.cred))


def _extract_peer_cn(conn: socket.socket) -> str:
    if not isinstance(conn, ssl.SSLSocket):
        return ""
    cert = conn.getpeercert()
    if not cert:
        return ""
    for rdn in cert.get("subject", ()):
        for attr_name, attr_val in rdn:
            if attr_name == "commonName":
                return str(attr_val)
    return ""


def _gsasl_step_bytes(sctx: ctypes.c_void_p, data: bytes | None) -> tuple[int, bytes]:
    out_ptr = ctypes.c_void_p(None)
    out_len = ctypes.c_size_t(0)
    if data is None:
        rc = LIBGSASL.gsasl_step(
            sctx, None, 0, ctypes.byref(out_ptr), ctypes.byref(out_len)
        )
    else:
        buf = ctypes.create_string_buffer(data, len(data))
        rc = LIBGSASL.gsasl_step(
            sctx,
            ctypes.cast(buf, ctypes.c_char_p),
            len(data),
            ctypes.byref(out_ptr),
            ctypes.byref(out_len),
        )
    token = b""
    if out_ptr.value is not None:
        if out_len.value > 0:
            token = ctypes.string_at(out_ptr.value, out_len.value)
        LIBGSASL.gsasl_free(out_ptr)
    return rc, token


def _handle_client(conn: socket.socket, ctx: ctypes.c_void_p, is_tls: bool) -> None:
    sctx = ctypes.c_void_p(None)
    custom_gss: _GssapiCustomSession | None = None
    peer_cn = _extract_peer_cn(conn)

    def _cleanup_session() -> None:
        nonlocal sctx, custom_gss
        if custom_gss is not None:
            custom_gss.close()
            custom_gss = None
        if sctx.value is not None:
            with _SESSION_LOCK:
                _SESSION_CONTEXT.pop(sctx.value, None)
            LIBGSASL.gsasl_finish(sctx)
            sctx = ctypes.c_void_p(None)

    try:
        rfile = conn.makefile("rb")
        wfile = conn.makefile("wb")
        while True:
            raw_line = rfile.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                continue

            parts = line.split(" ")
            cmd = parts[0].upper()

            if cmd == "PING":
                wfile.write(b"PONG\n")
                wfile.flush()
                continue

            if cmd == "QUIT":
                wfile.write(b"BYE\n")
                wfile.flush()
                break

            if cmd == "MECHLIST":
                out_ptr = ctypes.c_void_p(None)
                rc = LIBGSASL.gsasl_server_mechlist(ctx, ctypes.byref(out_ptr))
                if rc != GSASL_OK or out_ptr.value is None:
                    wfile.write(f"ERR {rc} mechlist_failed\n".encode("utf-8"))
                else:
                    mechs = ctypes.string_at(out_ptr.value).decode("utf-8").strip()
                    LIBGSASL.gsasl_free(out_ptr)
                    wfile.write(f"MECHS {mechs}\n".encode("utf-8"))
                wfile.flush()
                continue

            if cmd == "AUTH":
                _cleanup_session()
                if len(parts) < 2:
                    wfile.write(b"ERR 1 missing_mechanism\n")
                    wfile.flush()
                    continue
                mech = parts[1]
                opts: dict[str, str] = {}
                for token_opt in parts[2:]:
                    if "=" in token_opt:
                        k, v = token_opt.split("=", 1)
                        opts[k] = v
                qop_mask = int(opts.get("qop_mask", "1"))
                hostname = opts.get("host", DEFAULT_HOSTNAME)
                service = opts.get("service", DEFAULT_SERVICE)
                digest_qops = opts.get("digest_qops", "qop-auth")

                rc = LIBGSASL.gsasl_server_start(
                    ctx, mech.encode("utf-8"), ctypes.byref(sctx)
                )
                if rc != GSASL_OK or sctx.value is None:
                    err_name = (
                        LIBGSASL.gsasl_strerror_name(rc) or b"GSASL_ERROR"
                    ).decode("utf-8")
                    wfile.write(f"ERR {rc} {err_name}\n".encode("utf-8"))
                    wfile.flush()
                    continue

                with _SESSION_LOCK:
                    _SESSION_CONTEXT[sctx.value] = {
                        "tls": is_tls,
                        "peer_cn": peer_cn,
                        "hostname": hostname,
                        "service": service,
                        "digest_qops": digest_qops,
                    }

                if mech == "GSSAPI" and qop_mask != GSASL_QOP_AUTH:
                    try:
                        custom_gss = _GssapiCustomSession(sctx.value, qop_mask)
                    except Exception as exc:
                        wfile.write(f"ERR 43 {exc}\n".encode("utf-8"))
                        wfile.flush()
                        _cleanup_session()
                        continue
                    rc, challenge = custom_gss.step(None)
                else:
                    rc, challenge = _gsasl_step_bytes(sctx, None)

                if rc == GSASL_NEEDS_MORE:
                    if challenge:
                        b64 = base64.b64encode(challenge).decode("ascii")
                        wfile.write(f"CHALLENGE {b64}\n".encode("utf-8"))
                    else:
                        wfile.write(b"NEED_STEP\n")
                elif rc == GSASL_OK:
                    b64 = base64.b64encode(challenge).decode("ascii")
                    wfile.write(f"OK {b64}\n".encode("utf-8"))
                else:
                    err_name = (
                        LIBGSASL.gsasl_strerror_name(rc) or b"GSASL_ERROR"
                    ).decode("utf-8")
                    wfile.write(f"ERR {rc} {err_name}\n".encode("utf-8"))
                wfile.flush()
                continue

            if cmd == "STEP":
                if sctx.value is None:
                    wfile.write(b"ERR 1 no_active_session\n")
                    wfile.flush()
                    continue
                b64_arg = parts[1] if len(parts) > 1 else ""
                raw_in = base64.b64decode(b64_arg.encode("ascii")) if b64_arg else b""

                if custom_gss is not None:
                    rc, out_bytes = custom_gss.step(raw_in)
                else:
                    rc, out_bytes = _gsasl_step_bytes(sctx, raw_in)

                if rc == GSASL_NEEDS_MORE:
                    b64 = base64.b64encode(out_bytes).decode("ascii")
                    wfile.write(f"CHALLENGE {b64}\n".encode("utf-8"))
                elif rc == GSASL_OK:
                    b64 = base64.b64encode(out_bytes).decode("ascii")
                    wfile.write(f"OK {b64}\n".encode("utf-8"))
                else:
                    err_name = (
                        LIBGSASL.gsasl_strerror_name(rc) or b"GSASL_ERROR"
                    ).decode("utf-8")
                    wfile.write(f"ERR {rc} {err_name}\n".encode("utf-8"))
                wfile.flush()
                continue

            if cmd == "WRAP_ECHO":
                if sctx.value is None:
                    wfile.write(b"ERR 1 no_active_session\n")
                    wfile.flush()
                    continue
                b64_arg = parts[1] if len(parts) > 1 else ""
                force_conf: int | None = None
                for opt in parts[2:]:
                    if opt.startswith("force_conf="):
                        force_conf = int(opt.split("=", 1)[1])
                raw_in = base64.b64decode(b64_arg.encode("ascii")) if b64_arg else b""
                try:
                    if custom_gss is not None:
                        plain = custom_gss.unwrap(raw_in)
                        reply_plain = b"ECHO:" + plain
                        wrapped = custom_gss.wrap(reply_plain, force_conf=force_conf)
                    else:
                        out_ptr = ctypes.c_void_p(None)
                        out_len = ctypes.c_size_t(0)
                        in_buf = ctypes.create_string_buffer(raw_in, len(raw_in))
                        rc = LIBGSASL.gsasl_decode(
                            sctx,
                            ctypes.cast(in_buf, ctypes.c_char_p),
                            len(raw_in),
                            ctypes.byref(out_ptr),
                            ctypes.byref(out_len),
                        )
                        if rc != GSASL_OK:
                            raise RuntimeError(f"gsasl_decode rc={rc}")
                        plain = (
                            ctypes.string_at(out_ptr.value, out_len.value)
                            if out_ptr.value
                            else b""
                        )
                        if out_ptr.value:
                            LIBGSASL.gsasl_free(out_ptr)

                        reply_plain = b"ECHO:" + plain
                        enc_ptr = ctypes.c_void_p(None)
                        enc_len = ctypes.c_size_t(0)
                        rep_buf = ctypes.create_string_buffer(
                            reply_plain, len(reply_plain)
                        )
                        rc = LIBGSASL.gsasl_encode(
                            sctx,
                            ctypes.cast(rep_buf, ctypes.c_char_p),
                            len(reply_plain),
                            ctypes.byref(enc_ptr),
                            ctypes.byref(enc_len),
                        )
                        if rc != GSASL_OK:
                            raise RuntimeError(f"gsasl_encode rc={rc}")
                        wrapped = (
                            ctypes.string_at(enc_ptr.value, enc_len.value)
                            if enc_ptr.value
                            else b""
                        )
                        if enc_ptr.value:
                            LIBGSASL.gsasl_free(enc_ptr)

                    b64 = base64.b64encode(wrapped).decode("ascii")
                    wfile.write(f"WRAPPED {b64}\n".encode("utf-8"))
                except Exception as exc:
                    wfile.write(f"ERR 33 {exc}\n".encode("utf-8"))
                wfile.flush()
                continue

            wfile.write(b"ERR 1 unknown_command\n")
            wfile.flush()
    finally:
        _cleanup_session()
        try:
            conn.close()
        except OSError:
            pass


def _serve_listener(
    sock: socket.socket,
    ctx: ctypes.c_void_p,
    ssl_ctx: ssl.SSLContext | None = None,
) -> None:
    while True:
        client_sock, _ = sock.accept()
        if ssl_ctx is not None:
            try:
                conn = ssl_ctx.wrap_socket(client_sock, server_side=True)
            except ssl.SSLError as exc:
                print(f"[gsasl-server] TLS handshake error: {exc}", file=sys.stderr)
                client_sock.close()
                continue
            is_tls = True
        else:
            conn = client_sock
            is_tls = False

        t = threading.Thread(
            target=_handle_client,
            args=(conn, ctx, is_tls),
            daemon=True,
        )
        t.start()


def main() -> None:
    ctx = ctypes.c_void_p(None)
    rc = LIBGSASL.gsasl_init(ctypes.byref(ctx))
    if rc != GSASL_OK:
        raise RuntimeError(f"gsasl_init failed with rc={rc}")

    LIBGSASL.gsasl_callback_set(ctx, _gsasl_callback)

    plain_port = int(os.environ.get("GSASL_PORT", "2443"))
    tls_port = int(os.environ.get("GSASL_TLS_PORT", "2444"))
    certs_dir = os.environ.get("GSASL_CERTS_DIR", "/certs")
    keylog_path = os.environ.get("GSASL_TLS_KEYLOG", "")

    plain_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    plain_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    plain_sock.bind(("0.0.0.0", plain_port))
    plain_sock.listen(64)
    print(f"[gsasl-server] listening on plain TCP 0.0.0.0:{plain_port}")

    server_cert = os.path.join(certs_dir, "server", "server.pem")
    server_key = os.path.join(certs_dir, "server", "server.key")
    ca_cert = os.path.join(certs_dir, "cacert.pem")

    if os.path.isfile(server_cert) and os.path.isfile(server_key):
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=server_cert, keyfile=server_key)
        if os.path.isfile(ca_cert):
            ssl_ctx.load_verify_locations(cafile=ca_cert)
            ssl_ctx.verify_mode = ssl.CERT_OPTIONAL
        if keylog_path:
            os.makedirs(os.path.dirname(keylog_path), exist_ok=True)
            ssl_ctx.keylog_filename = keylog_path
            print(f"[gsasl-server] writing TLS keylog to {keylog_path}")

        tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_sock.bind(("0.0.0.0", tls_port))
        tls_sock.listen(64)
        print(f"[gsasl-server] listening on TLS TCP 0.0.0.0:{tls_port}")
        threading.Thread(
            target=_serve_listener,
            args=(tls_sock, ctx, ssl_ctx),
            daemon=True,
        ).start()

    _serve_listener(plain_sock, ctx, None)


if __name__ == "__main__":
    main()
