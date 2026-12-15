"""Decode Linux address ownership with the pyroute2 supplied by Debian trixie."""

from pyroute2.netlink.rtnl import RTM_NEWADDR
from pyroute2.netlink.rtnl.ifaddrmsg import ifaddrmsg


class AddressMessage(ifaddrmsg):
    nla_map = ifaddrmsg.nla_map[:9] + (
        ('IFA_RT_PRIORITY', 'uint32'),
        ('IFA_TARGET_NETNSID', 'int32'),
        ('IFA_PROTO', 'uint8'),
    )


AddressMessage().compile_nla()


def register(ipr):
    ipr.marshal.msg_map[RTM_NEWADDR] = AddressMessage
