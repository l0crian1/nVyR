"""Exercise installed QoS policies with packets crossing a namespace boundary."""

import json
import socket
import subprocess

import pytest

from nvyr.config_session import CommitError
from nvyr.helpers import qos, service_vrf
from nvyr.helpers.process import cli_cmd, cmd
from smoketests.support import configuration_case, operational, wait_for


def statistics(kind, name):
    value = json.loads(operational(f'show qos {kind} interface {name} json'))
    return value[name]['statistics']


def throughput():
    port = '54811'
    endpoint = service_vrf.command('QOSLAB', ['iperf3', '-s', '-1', '-B', '198.18.242.1', '-p', port])
    with subprocess.Popen(endpoint, stdout=subprocess.DEVNULL) as server:
        try:
            wait_for(lambda: cmd(service_vrf.command('QOSLAB', ['ss', '-Hln', 'sport', '=', ':' + port])),
                     bool, description='iperf listener')
            report = json.loads(cmd(['iperf3', '-c', '198.18.242.1', '-p', port, '-t', '4', '-O', '1', '-J']))
            return report['end']['sum_received']['bits_per_second'] / 1_000_000
        finally:
            server.terminate()


def test_classification_redirect_and_policing(config, request):
    dev, peer, target = 'veth49810', 'veth49811', 'ifb49810'
    with configuration_case(config, request, config.get_config()):
        for line in (
            'service-vrf name QOSLAB',
            f'interfaces virtual-ethernet {dev} peer-name {peer}',
            f'interfaces virtual-ethernet {peer} peer-name {dev}',
            f'interfaces virtual-ethernet {peer} service-vrf QOSLAB',
            f'interfaces virtual-ethernet {dev} address 198.18.242.0/31',
            f'interfaces virtual-ethernet {peer} address 198.18.242.1/31',
            f'interfaces virtual-ethernet {dev} address 2001:db8:498::/127',
            f'interfaces virtual-ethernet {peer} address 2001:db8:498::1/127',
            f'interfaces input {target} service-vrf QOSLAB',
            'qos policy shaper UP bandwidth 20mbit default-class 20',
            'qos policy shaper UP class 5 bandwidth 20mbit',
            'qos policy shaper UP class 10 parent 5 bandwidth 5mbit ceiling 20mbit',
            'qos policy shaper UP class 20 parent 5 bandwidth 10mbit queue fifo limit 200',
            'qos policy shaper UP class 30 parent 5 bandwidth 5mbit',
            'qos policy shaper UP rule 10 match packet-mark 0x30 mask 0xf0',
            'qos policy shaper UP rule 10 class 30',
            'qos policy shaper UP rule 12 match packet-mark 99',
            'qos policy shaper UP rule 12 class 30',
            'qos policy shaper UP rule 20 match dscp ef',
            'qos policy shaper UP rule 20 class 10',
            'qos policy cake DOWN bandwidth 3mbit diffserv diffserv4',
            'qos policy policer LIMIT bandwidth 1mbit burst 4kbyte',
            f'qos interface {dev} egress UP',
            f'qos interface {peer} ingress restore-connection-mark',
            f'qos interface {peer} ingress redirect {target}',
            f'qos interface {target} egress DOWN',
        ):
            config.set('set ' + line)
        config.commit()

        for family, address in [('-4', '198.18.242.1'), ('-6', '2001:db8:498::1')]:
            cmd(['ping', family, '-n', '-c3', '-i0.05', '-W2', '-Q', '0xbb', address])
        cmd(['ping', '-n', '-c3', '-i0.05', '-W2', '-m', '53', '-Q', '0xb8', '198.18.242.1'])
        cmd(['ping', '-n', '-c3', '-i0.05', '-W2', '-m', '99', '198.18.242.1'])
        classes = {row['handle']: row for row in statistics('shaper', dev)}
        assert classes[qos.classid(10)]['stats']['packets'] >= 6
        assert classes[qos.classid(30)]['stats']['packets'] >= 6
        assert '20 (default)' in operational(f'show qos shaper interface {dev} class 10 detail')
        assert statistics('cake', target)[0]['packets'] >= 9
        assert 'Bulk' in operational(f'show qos cake interface {target}')
        assert target in operational(f'show interfaces input {target} statistics')
        download = throughput()
        assert 2 < download < 3.5, download

        # Both the queue and the source's redirect must follow the replacement device.
        cmd(service_vrf.command('QOSLAB', ['ip', 'link', 'del', target]))
        wait_for(lambda: statistics('cake', target), bool, timeout=90, description='CAKE on recreated input')
        def redirected():
            reply = cli_cmd(['ping', '-n', '-c1', '-W1', '198.18.242.1'])
            return reply.returncode == 0 and statistics('cake', target)[0]['packets'] > 0

        wait_for(redirected, bool, description='traffic through the replacement input')

        config.delete(f'delete qos interface {peer} ingress redirect')
        config.commit()
        upload = throughput()
        assert 8 < upload < 11.5, upload

        config.set(f'set qos interface {peer} ingress policer LIMIT')
        config.commit()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for _ in range(500):
                sender.sendto(b'x' * 1000, ('198.18.242.1', 54810))
        action = statistics('policer', peer)
        assert 0 < action['stats']['drops'] < action['stats']['packets'], action
        assert action['stats']['overlimits'] >= action['stats']['drops'], action
        assert 'Exceed action' in operational(f'show qos policer interface {peer} detail')
        config.delete(f'delete qos interface {target}')
        config.commit()
        assert target in cmd(service_vrf.command('QOSLAB', ['ip', 'link', 'show', 'dev', target]))


def test_failed_attachment_restores_previous_rate(config, request):
    with configuration_case(config, request, config.get_config()):
        config.set('set interfaces dummy dum49818')
        config.set('set interfaces dummy dum49819')
        config.set('set qos policy cake FIRST bandwidth 10mbit')
        config.set('set qos interface dum49818 egress FIRST')
        config.commit()

        original = statistics('cake', 'dum49818')[0]['options']['bandwidth']
        cmd(['tc', 'qdisc', 'add', 'dev', 'dum49819', 'root', 'handle', '2:', 'fq_codel'])
        config.set('set qos policy cake FIRST bandwidth 2mbit')
        config.set('set qos interface dum49819 egress FIRST')
        with pytest.raises(CommitError, match='QoS apply failed'):
            config.commit()

        assert statistics('cake', 'dum49818')[0]['options']['bandwidth'] == original
        existing = cmd(['tc', 'qdisc', 'show', 'dev', 'dum49819', 'root'])
        assert 'fq_codel 2:' in existing
