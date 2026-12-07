#!/usr/bin/env python3
"""Operate DB-IP address groups through configd's serialized runtime interface."""

from tabulate import tabulate

from nvyr import opmode
from nvyr.helpers.geoip_config import COUNTRIES
from nvyr.helpers.geoip_regions import REGIONS
from nvyr.protocol import Client


def request(operation, namespace=None):
    client = Client('/run/nvyr/configd.sock')
    try:
        return client.request(operation, **({'namespace': namespace} if namespace else {}))
    finally:
        client.close()


@opmode.command
def update(namespace: str = None):
    print(request('geoip-update', namespace)['text'], end='')


@opmode.command
def region(name: str):
    print(tabulate([(code, COUNTRIES[code]) for code in REGIONS[name]], headers=['Code', 'Country']))


@opmode.command
def show(namespace: str = None):
    result = request('geoip-status', namespace)
    rows = []
    for name, dataset in result['datasets'].items():
        active = dataset['active'] or {}
        downloaded = dataset['downloaded'] or {}
        check = dataset['check'] or {}
        rows.append([name, active.get('release', 'None'), downloaded.get('release', 'None'),
                     active.get('applied', 'Never'), check.get('time', 'Never'), check.get('error') or 'None'])
    print(tabulate(rows, headers=['Dataset', 'Applied', 'Downloaded', 'Last applied (UTC)',
                                  'Last checked (UTC)', 'Last error']))
    for name, dataset in result['datasets'].items():
        if dataset['active']:
            print(f"{name} CSV SHA-1: {dataset['active']['sha1']}")
    print('Schedule: daily at midnight (router timezone)')
    print()
    if result['groups']:
        rows = [[item['family'].replace('ip', 'IP'), item['name'], ', '.join(item['countries']),
                 ', '.join(item['regions']), ', '.join(map(str, item['asns']))] for item in result['groups']]
        print(tabulate(rows, headers=['Family', 'Address-group', 'Countries', 'Regions', 'ASNs']))
    print(result['attribution'])


if __name__ == '__main__':
    opmode.run()
