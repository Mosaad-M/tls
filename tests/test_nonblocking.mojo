# ============================================================================
# test_nonblocking.mojo — TlsSocket.try_recv, pending() and fd()
# ============================================================================
# A socketpair stands in for the TCP connection and the test plays the server
# with crafted records (TLS 1.3 and 1.2, AES-128-GCM). try_recv must never
# wait for the network, must keep a partly received record, and must report
# end of stream and alerts exactly as recv does.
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


def _expect_empty(got: List[UInt8], why: String) raises:
    if len(got) != 0:
        raise Error(why + ": expected nothing yet, got " + String(len(got)) + " bytes")


def _expect_error(mut s: TlsSocket, why: String) raises:
    var message = String()
    try:
        _ = s.try_recv(100)
    except e:
        message = String(e)
    if message.byte_length() == 0:
        raise Error("try_recv succeeded, expected error containing '" + why + "'")
    if message.find(why) < 0:
        raise Error("wrong error: '" + message + "' (expected '" + why + "')")


# ── Cases (each run for TLS 1.3 and TLS 1.2) ────────────────────────────────

def _check_nothing_yet(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    _expect_empty(s.try_recv(100), "no data sent")
    if s.pending():
        raise Error("pending() is True with nothing received")
    # asking again must not have damaged anything
    send_all(p.peer, _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("hello")))
    if _text(s.try_recv(100)) != "hello":
        raise Error("data after an empty try_recv is wrong")
    p.close()


def _check_one_byte_at_a_time(v12: Bool) raises:
    # The record arrives a byte at a time; nothing is returned until it is
    # whole, and the bytes read so far are kept between calls.
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("hello world"))
    for i in range(len(wire) - 1):
        send_all(p.peer, _slice(wire, i, i + 1))
        _expect_empty(s.try_recv(100), "byte " + String(i) + " of " + String(len(wire)))
        if s.pending():
            raise Error("pending() is True for a partial record at byte " + String(i))
    send_all(p.peer, _slice(wire, len(wire) - 1, len(wire)))
    var got = s.try_recv(100)
    p.close()
    if _text(got) != "hello world":
        raise Error("record assembled from single bytes is wrong: '" + _text(got) + "'")


def _check_pending(v12: Bool) raises:
    # Two records arrive in one read. A short try_recv leaves plaintext and a
    # whole record buffered, which poll() on the descriptor cannot see.
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("first record"))
    _append(wire, _rec(v12, 1, CTYPE_APPLICATION_DATA, _bytes("second")))
    send_all(p.peer, wire)
    var a = s.try_recv(5)
    if _text(a) != "first":
        raise Error("first read: '" + _text(a) + "'")
    if not s.pending():
        raise Error("pending() is False with plaintext buffered")
    var b = s.try_recv(100)
    if _text(b) != " record":
        raise Error("second read: '" + _text(b) + "'")
    if not s.pending():
        raise Error("pending() is False with a whole record in the receive buffer")
    var c = s.try_recv(100)
    if _text(c) != "second":
        raise Error("third read: '" + _text(c) + "'")
    if s.pending():
        raise Error("pending() is True with everything consumed")
    _expect_empty(s.try_recv(100), "everything consumed")
    p.close()


def _check_authenticated_close(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("bye"))
    _append(wire, _rec(v12, 1, CTYPE_ALERT, _close_notify()))
    send_all(p.peer, wire)
    if _text(s.try_recv(100)) != "bye":
        raise Error("data before close_notify is wrong")
    _expect_error(s, "close_notify")
    p.close()
    if not s.close_notify_received():
        raise Error("close_notify_received() is False")


def _check_bare_close(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    send_all(p.peer, _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("x")))
    _ = external_call["close", Int32](p.peer)
    if _text(s.try_recv(100)) != "x":
        raise Error("data before the close is wrong")
    _expect_error(s, "without close_notify")
    _ = external_call["close", Int32](p.mine)


def _check_truncated_record(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    var wire = _rec(v12, 0, CTYPE_APPLICATION_DATA, _bytes("cut short"))
    send_all(p.peer, _slice(wire, 0, len(wire) - 3))
    _expect_empty(s.try_recv(100), "partial record")
    _ = external_call["close", Int32](p.peer)
    _expect_error(s, "truncated record")
    _ = external_call["close", Int32](p.mine)


def _check_flag_is_cleared(v12: Bool) raises:
    # After try_recv, a plain recv must wait for the network again (it waits
    # for the socket timeout here); a flag left set would return at once.
    var p = Pair()
    var s = _sock(v12, p.mine)
    s.set_timeout_ms(200)
    _expect_empty(s.try_recv(100), "nothing sent")
    var t0 = Int(perf_counter_ns())
    var message = String()
    try:
        _ = s.recv(100)
    except e:
        message = String(e)
    var waited_ms = (Int(perf_counter_ns()) - t0) // 1_000_000
    p.close()
    if message.find("read timed out") < 0:
        raise Error("recv after try_recv: expected a timeout, got '" + message + "'")
    if waited_ms < 100:
        raise Error("recv after try_recv returned after " + String(waited_ms) + " ms: it did not wait")


def _check_many_records(v12: Bool) raises:
    # 1 MiB in 64 records. One record is sent, then drained with try_recv: a
    # socketpair buffer can be as small as 200 KB on Linux, so sending it all
    # before reading would block this single thread.
    var p = Pair()
    p.grow_buffers(262144)  # macOS defaults to ~8 KB, less than one record
    var s = _sock(v12, p.mine)
    var chunk = _filled(16384, 0x61)
    var total = 0
    for i in range(64):
        send_all(p.peer, _rec(v12, UInt64(i), CTYPE_APPLICATION_DATA, chunk))
        var polls = 0
        while total < (i + 1) * 16384:
            var got = s.try_recv(65536)
            if len(got) == 0:
                polls += 1
                if polls > 1000:
                    raise Error("stuck at " + String(total) + " bytes")
                continue
            total += len(got)
    p.close()
    if total != 64 * 16384:
        raise Error("got " + String(total) + " bytes")


def _check_fd(v12: Bool) raises:
    var p = Pair()
    var s = _sock(v12, p.mine)
    if s.fd() != p.mine:
        raise Error("fd() is not the socket's descriptor")
    p.close()


def test_13_nothing_yet() raises:
    _check_nothing_yet(False)


def test_12_nothing_yet() raises:
    _check_nothing_yet(True)


def test_13_one_byte_at_a_time() raises:
    _check_one_byte_at_a_time(False)


def test_12_one_byte_at_a_time() raises:
    _check_one_byte_at_a_time(True)


def test_13_pending() raises:
    _check_pending(False)


def test_12_pending() raises:
    _check_pending(True)


def test_13_authenticated_close() raises:
    _check_authenticated_close(False)


def test_12_authenticated_close() raises:
    _check_authenticated_close(True)


def test_13_bare_close() raises:
    _check_bare_close(False)


def test_12_bare_close() raises:
    _check_bare_close(True)


def test_13_truncated_record() raises:
    _check_truncated_record(False)


def test_12_truncated_record() raises:
    _check_truncated_record(True)


def test_13_flag_is_cleared() raises:
    _check_flag_is_cleared(False)


def test_12_flag_is_cleared() raises:
    _check_flag_is_cleared(True)


def test_13_many_records() raises:
    _check_many_records(False)


def test_12_many_records() raises:
    _check_many_records(True)


def test_fd() raises:
    _check_fd(False)


def test_key_update_between_calls() raises:
    # TLS 1.3 KeyUpdate arrives in the middle of the stream: it is consumed
    # inside the fill loop, so try_recv returns the data on both sides of it.
    var p = Pair()
    var s = _sock13(p.mine)
    var old = Keys(_server_secret())
    var new = Keys(tls13_next_traffic_secret(_server_secret(), False))
    var ku: List[UInt8] = [24, 0, 0, 1, 0]
    send_all(p.peer, record_seal(CIPHER_AES_128_GCM, old.key, old.iv, 0, CTYPE_APPLICATION_DATA, _bytes("before")))
    send_all(p.peer, record_seal(CIPHER_AES_128_GCM, old.key, old.iv, 1, CTYPE_HANDSHAKE, ku))
    if _text(s.try_recv(100)) != "before":
        raise Error("data before the KeyUpdate is wrong")
    _expect_empty(s.try_recv(100), "KeyUpdate consumed, no data yet")
    send_all(p.peer, record_seal(CIPHER_AES_128_GCM, new.key, new.iv, 0, CTYPE_APPLICATION_DATA, _bytes("after")))
    var got = s.try_recv(100)
    p.close()
    if _text(got) != "after":
        raise Error("data after the KeyUpdate is wrong: '" + _text(got) + "'")


def _check_oversized_header_is_pending(v12: Bool) raises:
    # A record header that claims more than 2^14 + 256 bytes is an error that
    # try_recv raises without waiting for the body, so poll() would never fire:
    # pending() has to say so, and a failed socket stays pending.
    var p = Pair()
    var s = _sock(v12, p.mine)
    var hdr: List[UInt8] = [23, 3, 3, 0x7F, 0xFF]
    send_all(p.peer, hdr)
    _expect_error(s, "record too large")
    if not s.pending():
        raise Error("pending() is False on a socket that failed")
    _expect_error(s, "failed earlier")
    p.close()


def test_13_oversized_header_is_pending() raises:
    _check_oversized_header_is_pending(False)


def test_12_oversized_header_is_pending() raises:
    _check_oversized_header_is_pending(True)


def test_key_update_requested_is_answered() raises:
    # update_requested: the client answers inside try_recv with its own
    # KeyUpdate (a blocking send of one small record) and switches its keys.
    var p = Pair()
    var s = _sock13(p.mine)
    var old = Keys(_server_secret())
    var new = Keys(tls13_next_traffic_secret(_server_secret(), False))
    var ku: List[UInt8] = [24, 0, 0, 1, 1]
    send_all(p.peer, record_seal(CIPHER_AES_128_GCM, old.key, old.iv, 0, CTYPE_HANDSHAKE, ku))
    send_all(p.peer, record_seal(CIPHER_AES_128_GCM, new.key, new.iv, 0, CTYPE_APPLICATION_DATA, _bytes("data")))
    var got = s.try_recv(100)
    if _text(got) != "data":
        raise Error("data after the KeyUpdate is wrong: '" + _text(got) + "'")
    var reply = recv_exact(p.peer, 5)
    p.close()
    if reply[0] != CTYPE_APPLICATION_DATA:
        raise Error("the client did not answer the KeyUpdate")


def test_max_bytes_must_be_positive() raises:
    var p = Pair()
    var s = _sock13(p.mine)
    var message = String()
    try:
        _ = s.try_recv(0)
    except e:
        message = String(e)
    p.close()
    if message.find("max_bytes") < 0:
        raise Error("expected an error about max_bytes, got '" + message + "'")


def main() raises:
    var passed = 0
    var failed = 0
    print("=== TlsSocket.try_recv / pending / fd ===")
    run_test[test_13_nothing_yet]("TLS 1.3: nothing yet", passed, failed)
    run_test[test_12_nothing_yet]("TLS 1.2: nothing yet", passed, failed)
    run_test[test_13_one_byte_at_a_time]("TLS 1.3: record one byte at a time", passed, failed)
    run_test[test_12_one_byte_at_a_time]("TLS 1.2: record one byte at a time", passed, failed)
    run_test[test_13_pending]("TLS 1.3: pending()", passed, failed)
    run_test[test_12_pending]("TLS 1.2: pending()", passed, failed)
    run_test[test_13_authenticated_close]("TLS 1.3: close_notify", passed, failed)
    run_test[test_12_authenticated_close]("TLS 1.2: close_notify", passed, failed)
    run_test[test_13_bare_close]("TLS 1.3: close without close_notify", passed, failed)
    run_test[test_12_bare_close]("TLS 1.2: close without close_notify", passed, failed)
    run_test[test_13_truncated_record]("TLS 1.3: truncated record", passed, failed)
    run_test[test_12_truncated_record]("TLS 1.2: truncated record", passed, failed)
    run_test[test_13_flag_is_cleared]("TLS 1.3: recv waits again after try_recv", passed, failed)
    run_test[test_12_flag_is_cleared]("TLS 1.2: recv waits again after try_recv", passed, failed)
    run_test[test_13_many_records]("TLS 1.3: 1 MiB in 64 records", passed, failed)
    run_test[test_12_many_records]("TLS 1.2: 1 MiB in 64 records", passed, failed)
    run_test[test_fd]("fd()", passed, failed)
    run_test[test_key_update_between_calls]("TLS 1.3: KeyUpdate between calls", passed, failed)
    run_test[test_13_oversized_header_is_pending]("TLS 1.3: oversized header makes pending() true", passed, failed)
    run_test[test_12_oversized_header_is_pending]("TLS 1.2: oversized header makes pending() true", passed, failed)
    run_test[test_key_update_requested_is_answered]("TLS 1.3: KeyUpdate(update_requested) answered", passed, failed)
    run_test[test_max_bytes_must_be_positive]("max_bytes must be positive", passed, failed)
    print()
    print("Results:", passed, "passed,", failed, "failed")
    if failed > 0:
        raise Error(String(failed) + " test(s) failed")
