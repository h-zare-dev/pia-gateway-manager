"""Synthetic test fixtures. Contains no real country layouts, ports, or subnets."""


def direct_config():
    return {
        'wireguard': {'mtu': 1280, 'keepalive': 25},
        'shadowsocks': {'cipher': 'aes-128-gcm'},
        'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
        'countries': [
            {
                'country': 'XX', 'enabled': True, 'replicas': 1,
                'balancer_port': 8001, 'test_port_start': 8101,
                'shadowsocks_port_start': 8201, 'probe_port_start': 8301,
                'slots': [2],
            },
            {
                'country': 'YY', 'enabled': True, 'replicas': 1,
                'balancer_port': 8002, 'test_port_start': 8111,
                'shadowsocks_port_start': 8211, 'probe_port_start': 8311,
                'slots': [1],
            },
            {
                'country': 'ZZ', 'enabled': True, 'replicas': 1,
                'balancer_port': 8003, 'test_port_start': 8121,
                'shadowsocks_port_start': 8221, 'probe_port_start': 8321,
                'slots': [2],
            },
        ],
        'network': {
            'mode': 'kernel',
            'subnet': '10.77.0.0/27',
            'gateway': '10.77.0.1',
            'addresses': {
                'pia-xx-02': '10.77.0.11',
                'pia-yy-01': '10.77.0.12',
                'pia-zz-02': '10.77.0.13',
            },
        },
        'direct': True,
    }


def pooled_config(strategy='leastLoad'):
    codes = ('XX', 'YY', 'ZZ', 'AA', 'BB')
    countries = []
    addresses = {}
    ip_last = 11
    for idx, code in enumerate(codes):
        base = 8000 + idx * 100
        countries.append({
            'country': code, 'enabled': True, 'replicas': 2,
            'balancer_port': base + 1, 'test_port_start': base + 11,
            'shadowsocks_port_start': base + 21, 'probe_port_start': base + 31,
        })
        for n in (1, 2):
            addresses[f'pia-{code.lower()}-{n:02}'] = f'10.77.0.{ip_last}'
            ip_last += 1
    return {
        'wireguard': {'mtu': 1280, 'keepalive': 25},
        'shadowsocks': {'cipher': 'aes-128-gcm'},
        'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
        'countries': countries,
        'network': {
            'mode': 'kernel',
            'subnet': '10.77.0.0/27',
            'gateway': '10.77.0.1',
            'addresses': addresses,
        },
        'direct': True,
        'routing': {'strategy': strategy},
    }


def host_wg_direct_config(udp=True):
    return {
        'wireguard': {'mtu': 1280, 'keepalive': 25},
        'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
        'countries': [
            {
                'country': 'XX', 'enabled': True, 'replicas': 1,
                'balancer_port': 8001, 'test_port_start': 8101,
                'mark_start': 10001, 'table_start': 1001,
            },
            {
                'country': 'YY', 'enabled': True, 'replicas': 1,
                'balancer_port': 8002, 'test_port_start': 8102,
                'mark_start': 10002, 'table_start': 1002,
            },
        ],
        'network': {
            'mode': 'host_wg',
            'udp': udp,
            'dns_servers': ['https://1.1.1.1/dns-query'],
        },
        'routing': {'strategy': 'direct', 'include_test_ports': True},
    }


def host_wg_pooled_config(strategy='roundRobin', udp=True):
    return {
        'wireguard': {'mtu': 1280, 'keepalive': 25},
        'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
        'countries': [
            {
                'country': 'XX', 'enabled': True, 'replicas': 2,
                'balancer_port': 8001, 'test_port_start': 8101,
                'mark_start': 10001, 'table_start': 1001,
                'slots': [1, 3],
            },
            {
                'country': 'YY', 'enabled': True, 'replicas': 2,
                'balancer_port': 8002, 'test_port_start': 8111,
                'mark_start': 10011, 'table_start': 1011,
            },
        ],
        'network': {
            'mode': 'host_wg',
            'udp': udp,
            'dns_servers': ['https://1.1.1.1/dns-query'],
        },
        'routing': {'strategy': strategy, 'include_test_ports': True},
    }
