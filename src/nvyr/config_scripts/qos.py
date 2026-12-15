"""Validate traffic policy and hand its interface attachments to netlinkd."""

from nvyr.helpers import interfaces, qos


def get_config(context):
    section = context.effective.get('qos', {})
    if not section:
        return {}
    return {'qos': section, 'interfaces': context.effective.get('interfaces', {})}


def verify(configuration, context):
    # Validate the policy graph and interface placement before changing live queues.
    qos.verify(configuration)


def generate(configuration, context):
    return qos.bindings(configuration)


def apply(bindings, context):
    interfaces.manager.request('replace-qos', bindings=bindings)
