"""
How the tests talk to storage servers (and to oxend, for the node list).

Tests get a transport from the `rpc` fixture, selected with `--transport`, and use it as:

    conn = rpc.connect(snode)                   # snode: a dict with the ip/port_*/pubkey_* keys
                                                # that get_swarm returns in its `snodes` list
    fut = rpc.request(conn, 'store', payload)   # payload: bytes (json, or bt where supported)
    parts = fut.get()                           # [body] on success, [b'<code>', body] on error

Every transport delivers replies in that same shape, so that the tests do not care which transport
carried them.  `payload` may also be given as a list of at most one message part.

Transports with `monitor` set also carry message monitoring: `rpc.monitor(conn, body)` sends a
subscription request (bt body, bt reply in the same shape as above), and `rpc.on_notify(conn, cb)`
has `cb(body)` called with each notification the node pushes down that connection.  They also
start and resume monitor sessions with `rpc.monitor_session(conn, body)`, whose future gives the bt
reply body, or None from a node without session support; and `rpc.disconnect(conn)` closes a
connection, as a session's subscriber losing it would.
"""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

DEFAULT_TIMEOUT = timedelta(seconds=15)

# The testnet oxend the node list comes from.
OXEND_HTTP = "http://public.session.foundation:38157/json_rpc"


def _payload_bytes(payload):
    if isinstance(payload, (list, tuple)):
        assert len(payload) <= 1, "storage RPC requests take at most one message part"
        payload = payload[0] if payload else b''
    if isinstance(payload, str):
        payload = payload.encode()
    return payload


def _oxend_http(method, params):
    import requests

    r = requests.post(
        OXEND_HTTP,
        json={'jsonrpc': '2.0', 'id': '0', 'method': method, 'params': params},
        timeout=DEFAULT_TIMEOUT.total_seconds(),
    )
    r.raise_for_status()
    return r.json()['result']


def normalize_oxend_snode(sn):
    """Reshapes a get_service_nodes record into the dict shape get_swarm uses for `snodes`."""
    return {
        'ip': sn['public_ip'],
        'port_https': sn['storage_port'],
        'port_quic': sn['storage_lmq_port'],
        'pubkey_ed25519': sn['pubkey_ed25519'],
        'pubkey_x25519': sn['pubkey_x25519'],
        'pubkey_legacy': sn['service_node_pubkey'],
    }


class _Future:
    def __init__(self, fut):
        self._fut = fut

    def get(self):
        return self._fut.result()


class HTTPS:
    """Storage RPC over HTTPS (`POST /storage_rpc/v1` with a json `method`/`params` body).  The
    storage server's certificate is self-signed, so it is not verified; the tests care about the
    RPC, not the transport security."""

    name = 'https'
    bt = False
    monitor = False

    def __init__(self, workers=16):
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._workers = workers
        self._pool = ThreadPoolExecutor(workers)

    def close(self):
        self._pool.shutdown(wait=False)

    def connect(self, sn):
        import requests

        session = requests.Session()
        session.verify = False
        # Tests fire batches of concurrent requests at one node; give the connection pool room.
        session.mount('https://', requests.adapters.HTTPAdapter(pool_maxsize=self._workers))
        return (session, f"https://{sn['ip']}:{sn['port_https']}/storage_rpc/v1")

    def request(self, conn, method, payload=b'', *, timeout=DEFAULT_TIMEOUT):
        payload = _payload_bytes(payload)
        body = {'method': method, 'params': json.loads(payload) if payload else {}}
        session, url = conn

        def post():
            r = session.post(url, json=body, timeout=timeout.total_seconds())
            if r.status_code == 200:
                return [r.content]
            return [str(r.status_code).encode(), r.content]

        return _Future(self._pool.submit(post))

    oxend = staticmethod(_oxend_http)


# A QUIC reply to a json request is the json list [code, body]; to a bt request it is the bt list
# of the same.  These pull the body back out textually, so that it is byte-for-byte what the
# server produced rather than a re-serialisation.
_QUIC_JSON_WRAP = re.compile(rb'^\[(\d+),(.*)\]$', re.DOTALL)
_QUIC_BT_WRAP = re.compile(rb'^li(\d+)e(.*)e$', re.DOTALL)


def _quic_unwrap(body):
    """Returns (code, body) from a wrapped QUIC reply, or (None, body) for an unwrapped one (a
    plain-text error, a raw binary response, or a monitoring reply)."""
    for wrap in (_QUIC_JSON_WRAP, _QUIC_BT_WRAP):
        if m := wrap.match(body):
            return int(m.group(1)), m.group(2)
    return None, body


class _QuicReply:
    """Turns a seshquic request future into the reply shape described at the top of this file."""

    def __init__(self, fut):
        self._fut = fut

    def get(self):
        import seshquic

        try:
            body = self._fut.result()
        except seshquic.RequestError as e:
            # "<code> <reason>\n\n<body>", where <body> may itself be wrapped.
            header, _, rest = e.body.partition(b'\n\n')
            code = int(header.split(b' ', 1)[0])
            inner_code, rest = _quic_unwrap(rest)
            if inner_code is not None and rest.startswith(b'"'):
                rest = json.loads(rest).encode()
            return [str(code).encode(), rest]
        code, body = _quic_unwrap(body)
        return [body]


class _MonitorSessionReply:
    """A monitor_session reply: the bt body, or None if the node does not know the command."""

    def __init__(self, fut):
        self._fut = fut

    def get(self):
        import seshquic

        try:
            return self._fut.result()
        except seshquic.RequestError as e:
            if e.body.startswith(b"Invalid endpoint"):
                return None
            raise


class QUIC:
    """Storage RPC over QUIC, via the seshquic bindings for libquic: a bt-request stream on a
    connection with the storage server's client ALPN, where the request name is the RPC method.
    The server is authenticated by its ed25519 key; the client presents a throwaway one.
    Monitoring notifications arrive as commands pushed down the same stream."""

    name = 'quic'
    bt = True
    monitor = True

    ALPN = "oxenstorage"

    def __init__(self):
        import seshquic
        from nacl.signing import SigningKey

        sk = SigningKey.generate()
        self._creds = seshquic.Credentials.from_ed_keys(sk.encode(), sk.verify_key.encode())
        self._endpoint = seshquic.Endpoint("0.0.0.0:0")
        self._conns = {}

    def close(self):
        self._endpoint.close()

    def connect(self, sn):
        conn = self._endpoint.connect(
            (sn['ip'], sn['port_quic']),
            remote_pubkey=bytes.fromhex(sn['pubkey_ed25519']),
            creds=self._creds,
            alpns=[self.ALPN],
        )
        # The node pushes notifications down a connection's first stream, which is this one.
        stream = conn.open_bt_stream()
        self._conns[id(stream)] = conn
        return stream

    def disconnect(self, stream):
        self._conns.pop(id(stream)).close()

    def request(self, conn, method, payload=b'', *, timeout=DEFAULT_TIMEOUT):
        return _QuicReply(
            conn.request(method, _payload_bytes(payload), timeout=timeout.total_seconds())
        )

    def monitor(self, conn, body, *, timeout=DEFAULT_TIMEOUT):
        return _QuicReply(conn.request('monitor', body, timeout=timeout.total_seconds()))

    def monitor_session(self, conn, body, *, timeout=DEFAULT_TIMEOUT):
        return _MonitorSessionReply(
            conn.request('monitor_session', body, timeout=timeout.total_seconds())
        )

    def on_notify(self, conn, cb):
        conn.register_handler('notify', lambda m: cb(m.body))
        conn.register_handler('monitor_ended', lambda m: None)

    oxend = staticmethod(_oxend_http)


TRANSPORTS = {t.name: t for t in (HTTPS, QUIC)}
