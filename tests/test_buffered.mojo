# ============================================================================
# test_buffered.mojo — TlsSocket.ensure, buffered() and consume()
# ============================================================================
# A socketpair stands in for the TCP connection and the test plays the server
# with crafted records (TLS 1.3 and 1.2, AES-128-GCM). ensure must collect
# whole records until n bytes are there, keep what arrived when it times out
# or the peer closes, and keep the buffer bounded.
# ============================================================================

from std.ffi import external_call
from std.time import perf_counter_ns
from crypto.record import (
    record_seal, record_seal_12,
    CIPHER_AES_128_GCM, CTYPE_ALERT, CTYPE_APPLICATION_DATA, CTYPE_HANDSHAKE,
)
from crypto.handshake import tls13_traffic_keys, tls13_next_traffic_secret
from tls.socket import TlsSocket
from sockpair import Pair, send_all, recv_exact


def run_test[test_fn: def() thin raises -> None](
    name: String,
    mut passed: Int,
    mut failed: Int,
):
    try:
        test_fn()
        print("  PASS:", name)
        passed += 1
    except e:
        print("  FAIL:", name, "-", String(e))
        failed += 1


# ── Helpers ─────────────────────────────────────────────────────────────────

def _filled(n: Int, v: UInt8) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(v)
    return out^


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    for b in s.as_bytes():
        out.append(b)
    return out^


def _append(mut dst: List[UInt8], src: List[UInt8]):
    for i in range(len(src)):
        dst.append(src[i])


def _slice(data: List[UInt8], start: Int, end: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=end - start)
    for i in range(start, end):
        out.append(data[i])
    return out^


def _text(data: List[UInt8]) -> String:
    return String(unsafe_from_utf8=data.copy())


def _server_secret() -> List[UInt8]:
    return _filled(32, 0x5A)


def _client_secret() -> List[UInt8]:
    return _filled(32, 0xC3)


struct Keys(Movable):
    var key: List[UInt8]
    var iv: List[UInt8]

    def __init__(out self, secret: List[UInt8]) raises:
        var kp = tls13_traffic_keys(secret, 16, 12)
        self.key = kp[0].copy()
        self.iv = kp[1].copy()


def _sock13(fd: Int32) raises -> TlsSocket:
    var s = TlsSocket(fd)
    s._is12 = False
    s._keys.cipher = CIPHER_AES_128_GCM
    s._keys.use_sha384 = False
    s._keys.server_app_secret = _server_secret()
    s._keys.client_app_secret = _client_secret()
    var sk = Keys(_server_secret())
    var ck = Keys(_client_secret())
    s._keys.server_write_key = sk.key.copy()
    s._keys.server_write_iv = sk.iv.copy()
    s._keys.client_write_key = ck.key.copy()
    s._keys.client_write_iv = ck.iv.copy()
    return s^


def _sock12(fd: Int32) -> TlsSocket:
    var s = TlsSocket(fd)
    s._keys12.cipher = Int(CIPHER_AES_128_GCM)
    s._keys12.server_write_key = _filled(16, 0x51)
    s._keys12.server_write_iv = _filled(4, 0x15)
    s._is12 = True
    return s^


def _sock(v12: Bool, fd: Int32) raises -> TlsSocket:
    if v12:
        return _sock12(fd)
    return _sock13(fd)


def _rec(v12: Bool, seq: UInt64, ctype: UInt8, body: List[UInt8]) raises -> List[UInt8]:
    """One wire record carrying `body`, sealed under the test keys."""
    if v12:
        var payload = record_seal_12(CIPHER_AES_128_GCM, _filled(16, 0x51), _filled(4, 0x15), seq, ctype, body)
        var r = List[UInt8]()
        r.append(ctype)
        r.append(0x03)
        r.append(0x03)
        r.append(UInt8((len(payload) >> 8) & 0xFF))
        r.append(UInt8(len(payload) & 0xFF))
        _append(r, payload)
        return r^
    var sk = Keys(_server_secret())
    return record_seal(CIPHER_AES_128_GCM, sk.key, sk.iv, seq, ctype, body)


def _close_notify() -> List[UInt8]:
    var b = List[UInt8]()
    b.append(1)  # warning
    b.append(0)  # close_notify
    return b^



def _view(s: TlsSocket) -> String:
    var out = List[UInt8]()
    out.extend(s.buffered())
    return _text(out)


def _fails(mut s: TlsSocket, n: Int, why: String) raises:
    var message = String()
    try:
        s.ensure(n)
    except e:
        message = String(e)
    if message.byte_length() == 0:
        raise Error("ensure(" + String(n) + ") succeeded, expected an error containing '" + why + "'")
    if message.find(why) < 0:
        raise Error("wrong error: '" + message + "' (expected '" + why + "')")


def _check_spans_records(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("hello worl"))
    _append(wire, _rec(v12, 1, CTYPE_APPLICATION_DATA, _bytes("d")))
    send_all(p.peer, wire)
    s.ensure(11)
    if _view(s) != "hello world":
        raise Error("view after ensure(11): '" + _view(s) + "'")
    s.consume(6)
    if _view(s) != "world":
        raise Error("view after consume(6): '" + _view(s) + "'")
    s.ensure(3)  # already there: no read
    if _text(s.recv(100)) != "world":
        raise Error("recv after consume continues at the wrong byte")
    p.close()


def _check_consume_limits(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    send_all(p.peer, _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("abc")))
    s.ensure(3)
    s.consume(0)
    var message = String()
    try:
        s.consume(4)
    except e:
        message = String(e)
    if message.find("consume past") < 0:
        raise Error("consume(4) of 3 bytes: '" + message + "'")
    try:
        s.consume(-1)
        raise Error("consume(-1) succeeded")
    except e:
        if String(e).find("consume past") < 0:
            raise Error("consume(-1): '" + String(e) + "'")
    s.consume(3)
    if len(s.buffered()) != 0:
        raise Error("bytes left after consuming everything")
    p.close()


def _check_timeout_keeps_bytes(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    s.set_timeout_ms(100)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("0123456789"))
    var cut = len(wire) - 4
    send_all(p.peer, _slice(wire, 0, cut))
    _fails(s, 10, "read timed out")
    send_all(p.peer, _slice(wire, cut, len(wire)))
    s.ensure(10)
    if _view(s) != "0123456789":
        raise Error("record finished after a timeout is wrong: '" + _view(s) + "'")
    p.close()


def _check_close_before_n(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("abc"))
    _append(wire, _rec(v12, 1, CTYPE_ALERT, _close_notify()))
    send_all(p.peer, wire)
    _fails(s, 10, "close_notify")
    if _view(s) != "abc":
        raise Error("bytes before close_notify are lost: '" + _view(s) + "'")
    p.close()


def _check_bare_close_before_n(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    send_all(p.peer, _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("abc")))
    _ = external_call["close", Int32](p.peer)
    _fails(s, 10, "without close_notify")
    _ = external_call["close", Int32](p.mine)


def _check_buffer_stays_bounded(v12: Bool) raises:
    # Read 700 bytes at a time out of 1000-byte records: the buffer is usually
    # not empty, and without moving the unread tail forward it would keep
    # every record until it happens to drain.
    var p = Pair()
    var s = _sock(v12, p.mine)
    var seq = 0
    var biggest = 0
    for _ in range(60):
        if len(s.buffered()) < 700:  # send only what is needed: the pair's buffer is small
            send_all(p.peer, _rec(v12, UInt64(seq), CTYPE_APPLICATION_DATA, _filled(1000, UInt8(65 + seq % 26))))
            seq += 1
        s.ensure(700)
        if len(s._buf) > biggest:
            biggest = len(s._buf)
        s.consume(700)
    p.close()
    if biggest > 3000:
        raise Error("buffer grew to " + String(biggest) + " bytes for a 2 KB working set")


def _check_content_over_many_records(v12: Bool) raises:
    # 40 records of 997 bytes read in frames of 1500: values must line up.
    var p = Pair()
    var s = _sock(v12, p.mine)
    var total = 40 * 997
    var at = 0
    var sent = 0
    while at < total:
        var n = min(1500, total - at)
        while sent < 40 and sent * 997 < at + n:  # send only what is needed
            var body = List[UInt8](capacity=997)
            for k in range(997):
                body.append(UInt8((sent * 997 + k) % 251))
            send_all(p.peer, _rec(v12, UInt64(sent), CTYPE_APPLICATION_DATA, body))
            sent += 1
        s.ensure(n)
        var v = s.buffered()
        for k in range(n):
            if v[k] != UInt8((at + k) % 251):
                raise Error("wrong byte at " + String(at + k))
        s.consume(n)
        at += n
    p.close()


def test_13_spans_records() raises:
    _check_spans_records(False)


def test_12_spans_records() raises:
    _check_spans_records(True)

def test_13_consume_limits() raises:
    _check_consume_limits(False)


def test_12_consume_limits() raises:
    _check_consume_limits(True)

def test_13_timeout_keeps_bytes() raises:
    _check_timeout_keeps_bytes(False)


def test_12_timeout_keeps_bytes() raises:
    _check_timeout_keeps_bytes(True)

def test_13_close_before_n() raises:
    _check_close_before_n(False)


def test_12_close_before_n() raises:
    _check_close_before_n(True)

def test_13_bare_close_before_n() raises:
    _check_bare_close_before_n(False)


def test_12_bare_close_before_n() raises:
    _check_bare_close_before_n(True)

def test_13_buffer_stays_bounded() raises:
    _check_buffer_stays_bounded(False)


def test_12_buffer_stays_bounded() raises:
    _check_buffer_stays_bounded(True)

def test_13_content_over_many_records() raises:
    _check_content_over_many_records(False)


def test_12_content_over_many_records() raises:
    _check_content_over_many_records(True)


def main() raises:
    print("=== TlsSocket.ensure / buffered / consume ===")
    var passed = 0
    var failed = 0
    run_test[test_13_spans_records]("TLS 1.3: ensure spans records", passed, failed)
    run_test[test_12_spans_records]("TLS 1.2: ensure spans records", passed, failed)
    run_test[test_13_consume_limits]("TLS 1.3: consume limits", passed, failed)
    run_test[test_12_consume_limits]("TLS 1.2: consume limits", passed, failed)
    run_test[test_13_timeout_keeps_bytes]("TLS 1.3: timeout keeps bytes", passed, failed)
    run_test[test_12_timeout_keeps_bytes]("TLS 1.2: timeout keeps bytes", passed, failed)
    run_test[test_13_close_before_n]("TLS 1.3: close_notify before n", passed, failed)
    run_test[test_12_close_before_n]("TLS 1.2: close_notify before n", passed, failed)
    run_test[test_13_bare_close_before_n]("TLS 1.3: bare close before n", passed, failed)
    run_test[test_12_bare_close_before_n]("TLS 1.2: bare close before n", passed, failed)
    run_test[test_13_buffer_stays_bounded]("TLS 1.3: buffer stays bounded", passed, failed)
    run_test[test_12_buffer_stays_bounded]("TLS 1.2: buffer stays bounded", passed, failed)
    run_test[test_13_content_over_many_records]("TLS 1.3: content over many records", passed, failed)
    run_test[test_12_content_over_many_records]("TLS 1.2: content over many records", passed, failed)
    print()
    print("Results:", passed, "passed,", failed, "failed")
    if failed > 0:
        raise Error("test failures")
