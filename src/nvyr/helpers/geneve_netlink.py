"""Fixed-peer Geneve link I/O using the Linux rtnetlink ABI."""

from pyroute2.netlink import NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST
from pyroute2.netlink.rtnl import RTM_NEWLINK
from pyroute2.netlink.rtnl.ifinfmsg import ifinfmsg
from pyroute2.netlink.rtnl.ifinfmsg.plugins.geneve import geneve
from pyroute2.netlink.rtnl.ifinfmsg.plugins.vxlan import vxlan


class GeneveMessage(ifinfmsg):
    """The packaged pyroute2 lacks the port range and encodes DF as a 16-bit value."""

    class ifinfo(ifinfmsg.ifinfo):
        class geneve_data(geneve):
            port_range = vxlan.port_range
            nla_map = geneve.nla_map[:13] + (
                ('IFLA_GENEVE_DF', 'uint8'),
                ('IFLA_GENEVE_INNER_PROTO_INHERIT', 'flag'),
                ('IFLA_GENEVE_PORT_RANGE', 'port_range'),
            )

        data_map = dict(ifinfmsg.ifinfo.data_map, geneve=geneve_data)


for codec in (GeneveMessage.ifinfo.geneve_data, GeneveMessage.ifinfo, GeneveMessage):
    codec().compile_nla()


def attributes(original):
    message = GeneveMessage(data=original.data, offset=original.offset)
    message.decode()
    data = message.get_attr('IFLA_LINKINFO').get_attr('IFLA_INFO_DATA')
    result = {key.removeprefix('IFLA_GENEVE_'): value for key, value in data['attrs']}
    ports = result['PORT_RANGE']
    result['PORT_RANGE'] = [ports['low'], ports['high']]
    return result


def write(ipr, options, *, name=None, index=None):
    message = GeneveMessage()
    flags = NLM_F_REQUEST | NLM_F_ACK
    attrs = []
    if name is not None:
        attrs.append(('IFLA_IFNAME', name))
        flags |= NLM_F_CREATE | NLM_F_EXCL
    else:
        message['index'] = index

    data = []
    for key, value in options.items():
        if key == 'PORT_RANGE':
            value = {'low': value[0], 'high': value[1]}
        data.append(('IFLA_GENEVE_' + key, value))
    attrs.append(('IFLA_LINKINFO', {'attrs': [('IFLA_INFO_KIND', 'geneve'), ('IFLA_INFO_DATA', {'attrs': data})]}))
    message['attrs'] = attrs
    tuple(ipr.nlm_request(message, RTM_NEWLINK, flags))
