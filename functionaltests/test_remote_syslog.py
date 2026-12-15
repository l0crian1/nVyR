"""Receive messages from the installed rsyslog TCP and TLS outputs."""

from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

import pytest

from nvyr.helpers.process import cmd
from smoketests.support import configuration_case


@pytest.mark.parametrize('transport', ['tcp', 'tls'])
def test_stream_collector(config, request, transport):
    marker = uuid4().hex.encode()
    name = 'STREAM' + marker[:8].decode()
    with socket.socket() as listener, TemporaryDirectory(dir='/run') as directory:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(10)
        settings = f'set system logging remote {name}'
        with configuration_case(config, request, config.get_config()):
            config.set(f'{settings} address 127.0.0.1 port {listener.getsockname()[1]} transport {transport} source bgp')
            if transport == 'tls':
                certificate = Path(directory) / 'collector.pem'
                key = Path(directory) / 'collector.key'
                cmd(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
                     '-subj', '/CN=collector.test', '-addext', 'subjectAltName=DNS:collector.test',
                     '-keyout', str(key), '-out', str(certificate)])
                server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server.load_cert_chain(certificate, key)
                config.set(f'{settings} tls server-name collector.test ca-certificate {certificate}')
            config.commit()
            cmd(['logger', '-p', 'daemon.notice', '-t', 'bgpd', marker.decode()])
            connection, _ = listener.accept()
            connection.settimeout(10)
            stream = server.wrap_socket(connection, server_side=True) if transport == 'tls' else connection
            with stream:
                data = b''
                deadline = time.monotonic() + 10
                while marker not in data and time.monotonic() < deadline:
                    stream.settimeout(max(0.001, deadline - time.monotonic()))
                    block = stream.recv(16384)
                    assert block, 'Collector connection closed before the marker arrived'
                    data += block
                header, found, _ = data.partition(marker)
                assert found and header.split()[-4:] == [b'bgpd', b'-', b'bgp', b'-'], data
