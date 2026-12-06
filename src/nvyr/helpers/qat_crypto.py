"""Prefer the QAT ESP transforms through the Linux crypto configuration API."""

from errno import EEXIST

from pyroute2.netlink import NLM_F_ACK, NLM_F_REQUEST, nlmsg
from pyroute2.netlink.exceptions import NetlinkError
from pyroute2.netlink.nlsocket import NetlinkSocket

from nvyr.errors import RouterError


# linux/cryptouser.h. Priority 5000 takes precedence over the bundled AES-NI
# software ESP transform (4300). Only the named QAT ESP transforms are changed.
NETLINK_CRYPTO = 21
CRYPTO_MSG_NEWALG = 0x10
CRYPTO_MSG_UPDATEALG = 0x12
ESP_PRIORITY = 5000


class CryptoAlgorithm(nlmsg):
    fields = (('name', '64s'), ('driver', '64s'), ('module', '64s'),
              ('type', 'I'), ('mask', 'I'), ('refcnt', 'I'), ('flags', 'I'))
    nla_map = (('UNSPEC', 'none'), ('PRIORITY', 'uint32'))


def prefer_esp_transforms():
    with NetlinkSocket(family=NETLINK_CRYPTO) as channel:
        for digest in ('sha256', 'sha512'):
            # XFRM requests this outer IV generator when installing an ESP SA.
            driver = f'echainiv(qat_aes_cbc_hmac_{digest})'
            message = CryptoAlgorithm()
            message['name'] = message['module'] = b''
            message['driver'] = driver.encode()
            message['attrs'] = [('PRIORITY', ESP_PRIORITY)]
            flags = NLM_F_REQUEST | NLM_F_ACK
            try:
                channel.nlm_request(message, CRYPTO_MSG_NEWALG, flags)
            except NetlinkError as error:
                if error.code != EEXIST:
                    raise RouterError(f'Could not select QAT transform {driver}: {error}') from error
                channel.nlm_request(message, CRYPTO_MSG_UPDATEALG, flags)
