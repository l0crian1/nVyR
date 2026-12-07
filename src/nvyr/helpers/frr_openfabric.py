"""Read and reconcile fabricd's part of integrated FRR configuration."""

import re

from nvyr.helpers.frr_interface_protocol import InterfaceProtocol


class OpenFabric(InterfaceProtocol):
    process = re.compile(r'router openfabric nvyr')
    interface_prefix = ('ip router openfabric ', 'ipv6 router openfabric ', 'openfabric ')

    def normalize(self, commands, interface):
        if interface:
            defaults = {'openfabric metric 10', 'openfabric hello-interval 3', 'openfabric hello-multiplier 10',
                        'openfabric csnp-interval 10', 'openfabric psnp-interval 2', 'no openfabric passive'}
            # fabricd lists only circuit topologies explicitly disabled by the operator.
            return sorted(line for line in commands - defaults if not line.startswith('openfabric topology '))

        defaults = {'lsp-mtu 1497', 'lsp-gen-interval 30', 'lsp-refresh-interval 900',
                    'max-lsp-lifetime 1200', 'spf-interval 1', 'triggered-csnp-delay 500'}
        lines = set()
        for line in commands - defaults:
            if line.startswith(('redistribute ', 'default-information ')):
                line = re.sub(r' metric 0(?= |$)', '', line)
            lines.add(line)
        # fabricd checks the refresh interval against the current lifetime as it reads each line.
        order = {'net': 0, 'max-lsp-lifetime': 1}
        return sorted(lines, key=lambda line: (order.get(line.split()[0], 2), line))


adapter = OpenFabric()
