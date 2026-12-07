"""Babel's native configuration writer omits link-type-dependent defaults."""

import re

from nvyr.helpers.frr_interface_protocol import InterfaceProtocol


class Babel(InterfaceProtocol):
    process = re.compile(r'router babel')
    interface_prefix = 'babel '

    def normalize(self, commands, interface):
        if not interface:
            return sorted(commands - {'babel diversity-factor 256', 'babel resend-delay 2000',
                                      'babel smoothing-half-life 4'})

        defaults = {'babel wireless', 'babel hello-interval 4000', 'babel update-interval 16000',
                    'babel rtt-min 10', 'babel rtt-max 120', 'babel rtt-decay 42',
                    'babel max-rtt-penalty 150'}
        if 'babel wired' in commands:
            defaults.update({'babel rxcost 96', 'babel split-horizon', 'babel channel noninterfering'})
        else:
            defaults.update({'babel rxcost 256', 'no babel split-horizon', 'babel channel interfering'})

        # Selecting the type resets cost, channel and split horizon in babeld.
        return sorted(commands - defaults, key=lambda line: (line != 'babel wired', line))


adapter = Babel()
