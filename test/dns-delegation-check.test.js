import assert from 'node:assert/strict';
import test from 'node:test';

import {
    getZoneApex,
    getMinimizedQnames,
    normalizeUserDomain,
    summarizeRfc9471Referral,
    traceDomain
} from '../dns-delegation-check.js';

function createZoneApexTestDependencies(responses) {
    return {
        resolveServerIPs: async (name) => name === 'a.root-servers.net' ? ['192.0.2.1'] : [],
        queryDirectlyUDP: async (qname, serverIp, cache, qType) => {
            const response = responses.find(item => item.qname === qname && item.serverIp === serverIp && item.qType === qType);
            assert.ok(response, `モック DNS 応答がありません: ${qType} ${qname} (${serverIp})`);
            return response.value;
        }
    };
}

function referralResponse(zone, nsName, nsIp) {
    return {
        flags: 0,
        answers: [],
        authorities: [{ type: 'NS', name: zone, data: nsName }],
        additionals: [{ type: 'A', name: nsName, data: nsIp }]
    };
}

function createTraceTestDependencies(responseByServer, resolvedIPs = {}) {
    return {
        resolveServerIPs: async (name) => resolvedIPs[name] || null,
        queryDirectlyUDP: async (domain, serverIp, cache, qType) => {
            const response = qType === 'SOA'
                ? { flags: 1024, answers: [{ type: 'SOA', name: domain, data: {} }], authorities: [] }
                : responseByServer[serverIp];
            assert.ok(response, `モック DNS 応答がありません: ${domain} (${serverIp})`);
            return response;
        }
    };
}

test('共通referral候補でも委任診断はNS順のA/AAAAとglueless自己解決を維持する', async () => {
    const queried = [];
    const resolved = [];
    const domain = 'child.example.com';
    const nsNames = ['ns2.child.example.com', 'NS1.Child.Example.COM.', 'ns.external.net', 'ns1.child.example.com'];
    const result = await traceDomain(domain, ['192.0.2.10'], new Map(), null, 1, [], {}, {
        resolveServerIPs: async name => {
            resolved.push(name);
            return ['192.0.2.3'];
        },
        queryDirectlyUDP: async (name, ip) => {
            queried.push(ip);
            return ip === '192.0.2.10' ? {
                flags: 0, answers: [],
                authorities: nsNames.map(data => ({ name: domain, type: 'NS', data })),
                additionals: [
                    { name: 'ns1.child.example.com', type: 'AAAA', data: '2001:db8::1' },
                    { name: 'ns.external.net', type: 'A', data: '192.0.2.99' },
                    { name: 'ns2.child.example.com', type: 'A', data: '192.0.2.2' },
                    { name: 'ns1.child.example.com', type: 'A', data: '192.0.2.1' }
                ]
            } : { error: 'TIMEOUT' };
        }
    });
    assert.deepEqual(queried, ['192.0.2.10', '192.0.2.2', '2001:db8::1', '192.0.2.1', '192.0.2.3']);
    assert.deepEqual(resolved, ['ns.external.net']);
    assert.equal(result[0].status, 'DELEGATED');
    assert.deepEqual(result.slice(1).map(log => log.status), Array(4).fill('LAME_DELEGATION_TIMEOUT'));
});

test('ドメイン入力を正規化し、不正な値を拒否する', () => {
    assert.equal(normalizeUserDomain(' HTTPS://Example.COM/ '), 'example.com');
    assert.equal(normalizeUserDomain('a.example.com.'), 'a.example.com');
    assert.equal(normalizeUserDomain(' COM. '), 'com');
    assert.equal(normalizeUserDomain('example.com/path'), '');
    assert.equal(normalizeUserDomain('localhost'), '');
    assert.equal(normalizeUserDomain('_ACME-Challenge.office.example.'), '_acme-challenge.office.example');
    assert.equal(normalizeUserDomain('bad_domain.example'), 'bad_domain.example');
    assert.equal(normalizeUserDomain(`${'_'.repeat(63)}.example`), `${'_'.repeat(63)}.example`);
    assert.equal(normalizeUserDomain(`${'_'.repeat(64)}.example`), '');
    const maxLengthName = `${'_'.repeat(63)}.${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(61)}`;
    assert.equal(normalizeUserDomain(maxLengthName), maxLengthName);
    assert.equal(normalizeUserDomain(`${maxLengthName}c`), '');
    assert.equal(normalizeUserDomain('_acme..example'), '');
    assert.equal(normalizeUserDomain('-_acme.example'), '');
    assert.equal(normalizeUserDomain('_acme-.example'), '');
    assert.equal(normalizeUserDomain(''), '');
});

test('TLD のゾーン頂点をルートからの委任で特定する', async () => {
    const rootIP = '192.0.2.1';
    const tldServerIP = '192.0.2.2';
    const queries = [];
    const resolvedNames = [];
    const result = await getZoneApex('com', new Map(), {
        resolveServerIPs: async name => {
            resolvedNames.push(name);
            return name === 'a.root-servers.net' ? [rootIP] : [tldServerIP];
        },
        queryDirectlyUDP: async (name, serverIp) => {
            queries.push([name, serverIp]);
            if (serverIp === rootIP) {
                return referralResponse('com', 'a.gtld-servers.net', tldServerIP);
            }
            return {
                flags: 1024,
                answers: [{ type: 'NS', name: 'com', data: 'a.gtld-servers.net' }],
                authorities: []
            };
        }
    });

    assert.equal(result.zoneApex, 'com');
    assert.equal(result.parentZone, '');
    assert.deepEqual(result.parentServerIPs, [rootIP]);
    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'ZONE_CANDIDATE_FOUND'
    ]);
    assert.deepEqual(queries, [['com', rootIP], ['com', tldServerIP]]);
    assert.deepEqual(resolvedNames, ['a.root-servers.net', 'a.gtld-servers.net']);
});

test('最小化した問い合わせ名をルートから順に作る', () => {
    assert.deepEqual(getMinimizedQnames('www.Example.COM.'), [
        'com',
        'example.com',
        'www.example.com'
    ]);
});

test('ゾーン頂点探索は名前解決と DNS クエリに AbortSignal を渡す', async () => {
    const controller = new AbortController();
    const querySignals = [];
    let resolverSignal;
    const result = await getZoneApex('com', new Map(), {
        signal: controller.signal,
        resolveServerIPs: async (name, dependencies) => {
            resolverSignal = dependencies.signal;
            return ['192.0.2.1'];
        },
        queryDirectlyUDP: async (name, serverIp, cache, qType, options) => {
            querySignals.push(options.signal);
            return qType === 'NS'
                ? { flags: 1024, answers: [{ type: 'NS', name: 'com', data: 'a.root-servers.net' }] }
                : { flags: 1024, answers: [] };
        }
    });

    assert.equal(result.zoneApex, 'com');
    assert.equal(resolverSignal, controller.signal);
    assert.ok(querySignals.length > 0);
    assert.ok(querySignals.every(signal => signal === controller.signal));
});

test('RFC 9471 要約で in-domain glue の不足とゾーン外アドレスを示す', () => {
    const nsRecords = [
        { type: 'NS', name: 'child.example.com', data: 'ns1.child.example.com' },
        { type: 'NS', name: 'child.example.com', data: 'ns2.external.example.net' },
        { type: 'NS', name: 'child.example.com', data: 'ns3.sibling.example.com' }
    ];
    const additionals = [
        { type: 'A', name: 'ns1.child.example.com', data: '192.0.2.10' },
        { type: 'A', name: 'ns2.external.example.net', data: '192.0.2.11' },
        { type: 'A', name: 'ns3.sibling.example.com', data: '192.0.2.12' }
    ];

    const summary = summarizeRfc9471Referral(nsRecords, additionals, 'udp-truncated');

    assert.match(summary, /TCP で再取得しました/);
    assert.match(summary, /in-domain glue: \[ns1\.child\.example\.com\]/);
    assert.match(summary, /\[ns3\.sibling\.example\.com: 192\.0\.2\.12\] は sibling glue ですが、本ツールの動作モードが strict glue のため採用せず、名前解決を行います。/);
    assert.match(summary, /\[ns2\.external\.example\.net: 192\.0\.2\.11\] は RFC 9499 では unrelated に分類されるため、偽装アドレスを使わせる攻撃への対策として採用せず、名前解決を行います。/);
});

test('グルー情報は親の ADDITIONAL 全レコードを保持し、NS アドレスを RFC 9499 に分類する', async () => {
    const zone = 'child.sub.example.com';
    const nsNames = [
        'NS.Child.Sub.Example.COM.', zone, 'ns.sibling.example.com',
        'example.com', 'ns.notexample.com'
    ];
    const additionals = nsNames.map((name, index) => ({
        name, type: index === 1 ? 'AAAA' : 'A', ttl: 3600, class: 'IN',
        data: index === 1 ? '2001:db8::1' : `192.0.2.${10 + index}`
    }));
    additionals.push(
        { type: 'A', name: 'not-an-ns.child.sub.example.com', ttl: 60, data: '192.0.2.99' },
        { type: 'TXT', name: zone, ttl: 60, data: [Buffer.from('test')] },
        { type: 'OPT', name: '.', udpPayloadSize: 1232, options: [] }
    );
    const response = {
        flags: 0, answers: [],
        authorities: nsNames.map(data => ({ type: 'NS', name: zone, data })),
        additionals
    };
    const result = await traceDomain(zone, ['192.0.2.1'], new Map(), null, 1, [], {},
        createTraceTestDependencies({
            '192.0.2.1': response,
            '192.0.2.10': { error: 'TIMEOUT' },
            '2001:db8::1': { error: 'TIMEOUT' }
        }),
        { '192.0.2.1': 'ns.parent.example.com' }, 'example.com');
    const info = result[0].glueInfo;
    assert.equal(info.server, '192.0.2.1');
    assert.equal(info.serverName, 'ns.parent.example.com');
    assert.equal(info.parentZone, 'example.com');
    assert.equal(info.delegatedZone, zone);
    assert.deepEqual(info.records.map(record => record.classification), [
        'in-domain', 'in-domain', 'sibling domain', 'sibling domain', 'unrelated', null, null
    ]);
    assert.deepEqual(info.records.map(({ classification, ...record }) => record), additionals.slice(0, -1));
    assert.equal(response.additionals.at(-1).type, 'OPT', '元の DNS 応答を変更しない');
});

test('グルー情報はルートを親とする sibling domain を分類する', async () => {
    const result = await traceDomain('com', ['192.0.2.1'], new Map(), null, 1, [], {},
        createTraceTestDependencies({
            '192.0.2.1': referralResponse('com', 'a.gtld-servers.net', '192.0.2.2')
        }), {}, '');
    assert.equal(result[0].glueInfo.parentZone, '.');
    assert.equal(result[0].glueInfo.records[0].classification, 'sibling domain');
});

test('ルートreferralは共通分類で表示し、in-domain-onlyで採用とNS自己解決を分離する', async () => {
    const queriedServers = [];
    const resolvedNames = [];
    const result = await getZoneApex('com', new Map(), {
        queryDirectlyUDP: async (name, ip) => {
            queriedServers.push(ip);
            if (ip === '192.0.2.1') {
                return {
                    flags: 0,
                    authorities: [
                        { type: 'NS', name: 'com', data: 'ns.com' },
                        { type: 'NS', name: 'com', data: 'a.gtld-servers.net' }
                    ],
                    additionals: [
                        { type: 'A', name: 'a.gtld-servers.net', data: '192.0.2.99' },
                        { type: 'A', name: 'ns.com', data: '192.0.2.2' }
                    ]
                };
            }
            assert.ok(['192.0.2.2', '192.0.2.3'].includes(ip));
            return {
                flags: 1024,
                answers: [{ type: 'NS', name, data: 'ns.com' }]
            };
        },
        resolveServerIPs: async (name, dependencies) => {
            resolvedNames.push(name);
            // 診断対象の採用方針を、入れ子の NS 自己解決へ強制しない。
            assert.equal(dependencies.gluePolicy, undefined);
            if (name === 'a.root-servers.net') return ['192.0.2.1'];
            assert.equal(name, 'a.gtld-servers.net');
            return ['192.0.2.3'];
        }
    });
    assert.equal(result.zoneApex, 'com');
    assert.deepEqual(resolvedNames, ['a.root-servers.net', 'a.gtld-servers.net']);
    assert.ok(!queriedServers.includes('192.0.2.99'));
    const log = result.explorationLogs.find(entry => entry.status === 'FOLLOW_DELEGATION');
    assert.deepEqual(log.glueIPs, ['192.0.2.2']);
    assert.deepEqual(log.glueInfo.records.map(record => record.classification), [
        'sibling domain', 'in-domain'
    ]);
    assert.match(log.rfc9471, /sibling glue.*採用せず/);
});

test('委任追跡のルート表記がドットでもsibling分類と不採用を維持する', async () => {
    const result = await traceDomain('com', ['192.0.2.1'], new Map(), null, 1, [], {},
        createTraceTestDependencies({
            '192.0.2.1': referralResponse('com', 'a.gtld-servers.net', '192.0.2.99')
        }), {}, '.');
    assert.equal(result[0].glueInfo.records[0].classification, 'sibling domain');
    assert.equal(result[1].status, 'LAME_DELEGATION_NO_NS_IP_ADDRESS');
    assert.match(result[0].rfc9471, /sibling glue.*採用せず/);
});

test('ゾーン頂点探索は、最初の親の委任先を名前解決できなければ、内容の異なるほかの親の委任をたどる', async () => {
    const rootResponse = referralResponse('com', 'ns.com', '192.0.2.2');
    rootResponse.additionals.push({ type: 'A', name: 'ns.com', data: '192.0.2.3' });
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        // 最初の親は Glue のない NS 名を返し、その名前は解決できない
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            flags: 0, answers: [], authorities: [{ type: 'NS', name: 'example.com', data: 'ns.unresolvable.net' }], additionals: []
        } },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.10') },
        { qname: 'example.com', serverIp: '192.0.2.10', qType: 'NS', value: {
            flags: 1024, answers: [{ type: 'NS', name: 'example.com', data: 'ns.example.com' }], authorities: []
        } }
    ]));

    assert.equal(result.zoneApex, 'example.com');
    assert.ok(!result.explorationLogs.some(log => log.status === 'LAME_DELEGATION_NO_NS_IP_ADDRESS'));
    assert.deepEqual(result.explorationLogs.find(log => log.qname === 'example.com' && log.status === 'FOLLOW_DELEGATION').nextServer, ['ns.example.com']);
    // 名前解決できなかった親も、委任追跡で委任先を確認する
    assert.deepEqual(result.parentServerIPs, ['192.0.2.3', '192.0.2.2']);
});

test('ゾーン頂点探索は、追跡できなかった委任の名前解決結果も親サーバーと対応付けて残す', async () => {
    const rootResponse = referralResponse('com', 'ns.com', '192.0.2.2');
    rootResponse.additionals.push({ type: 'A', name: 'ns.com', data: '192.0.2.3' });
    const glueless = nsName => ({
        flags: 0, answers: [], authorities: [{ type: 'NS', name: 'example.com', data: nsName }], additionals: []
    });
    const responses = [
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: glueless('ns.failed.net') },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: glueless('ns.expired.net') }
    ];
    const nxdomain = { rcode: 'NXDOMAIN', flags: 1024, answers: [], authorities: [{ type: 'SOA', name: 'net', ttl: 900, data: { minimum: 900 } }] };
    const result = await getZoneApex('example.com', new Map(), {
        ...createZoneApexTestDependencies(responses),
        // ns.expired.net は TLD が NXDOMAIN を返し、ns.failed.net は応答を得られない
        resolveServerIPs: async (name, options) => {
            if (name === 'a.root-servers.net') return ['192.0.2.1'];
            if (name === 'ns.expired.net') {
                for (const type of ['A', 'AAAA']) await options.queryDirectlyUDP(name, '192.0.2.1', new Map(), type);
            }
            return [];
        },
        queryDirectlyUDP: async (qname, serverIp, cache, qType) => qname === 'ns.expired.net'
            ? nxdomain
            : responses.find(item => item.qname === qname && item.serverIp === serverIp && item.qType === qType).value
    });

    assert.equal(result.zoneApex, '');
    const log = result.explorationLogs.find(entry => entry.status === 'FOLLOW_DELEGATION' && entry.qname === 'example.com');
    assert.deepEqual(log.nsAddressResolutions.map(({ nsName, status, referralServer, nxdomainZone }) =>
        [nsName, status, referralServer, nxdomainZone ?? null]), [
        ['ns.failed.net', 'FAILED', '192.0.2.2', null],
        ['ns.expired.net', 'NXDOMAIN', '192.0.2.3', 'net']
    ]);
});

test('ゾーン頂点探索は全親サーバーの ADDITIONAL と通信失敗を別々に保持する', async () => {
    const parentIPs = ['192.0.2.2', '192.0.2.3', '2001:db8::4', '192.0.2.5'];
    const rootResponse = referralResponse('com', 'ns.com', parentIPs[0]);
    rootResponse.additionals = parentIPs.map(data => ({
        type: data.includes(':') ? 'AAAA' : 'A', name: 'ns.com', data
    }));
    const first = referralResponse('example.com', 'ns.example.com', '192.0.2.10');
    const last = {
        flags: 0, answers: [],
        authorities: [
            { type: 'NS', name: 'example.com', data: 'ns.other.com' },
            { type: 'NS', name: 'example.com', data: 'ns.example.net' }
        ],
        additionals: [
            { type: 'A', name: 'ns.other.com', data: '192.0.2.50' },
            { type: 'AAAA', name: 'ns.example.net', data: '2001:db8::50' }
        ]
    };
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: parentIPs[0], qType: 'NS', value: first },
        { qname: 'example.com', serverIp: parentIPs[1], qType: 'NS', value: { flags: 0, authorities: [], additionals: [{ type: 'OPT', name: '.', options: [] }] } },
        { qname: 'example.com', serverIp: parentIPs[2], qType: 'NS', value: { error: 'TIMEOUT', detail: 'no response' } },
        { qname: 'example.com', serverIp: parentIPs[3], qType: 'NS', value: last },
        { qname: 'example.com', serverIp: '192.0.2.10', qType: 'NS', value: { error: 'TIMEOUT' } }
    ]));
    assert.equal(result.zoneApex, 'example.com');
    assert.deepEqual(result.parentServerIPs, [parentIPs[0], parentIPs[3]], '委任の内容が異なる親サーバーは、内容ごとに 1 台ずつ追跡する');
    const infos = result.parentGlueInfos;
    assert.deepEqual(infos.map(info => info.server), parentIPs);
    assert.ok(infos.every(info => info.parentZone === 'com' && info.delegatedZone === 'example.com' && info.serverName === 'ns.com'));
    assert.deepEqual(infos[0].nsRrset, ['ns.example.com']);
    assert.equal(infos[0].records[0].classification, 'in-domain');
    assert.equal(infos[0].records[0].data, '192.0.2.10');
    assert.deepEqual(infos[1].nsRrset, []);
    assert.deepEqual(infos[1].records, []);
    assert.equal(infos[2].nsRrset, null);
    assert.equal(infos[2].records, null);
    assert.equal(infos[2].error, 'TIMEOUT');
    assert.equal(infos[2].detail, 'no response');
    assert.deepEqual(infos[3].nsRrset, ['ns.example.net', 'ns.other.com']);
    assert.deepEqual(infos[3].records.map(record => record.classification), ['sibling domain', 'unrelated']);
    assert.equal(result.parentNsComparison.status, 'MISMATCH_INCOMPLETE');
    assert.equal(result.parentNsComparison.queriedServerCount, 4);
    assert.equal(result.parentNsComparison.respondingServerCount, 3);
    assert.deepEqual(result.parentNsComparison.missingServers, [{
        server: parentIPs[1], serverName: 'ns.com'
    }]);
    assert.deepEqual(result.parentNsComparison.unavailableServers, [{
        server: parentIPs[2], serverName: 'ns.com', error: 'TIMEOUT', detail: 'no response'
    }]);
});

test('親サーバーの委任 NS RRset 比較は順序・大文字小文字・末尾ドットを無視する', async () => {
    const rootIP = '192.0.2.1';
    const parentIPs = ['192.0.2.2', '192.0.2.3'];
    const rootResponse = referralResponse('com', 'ns.com', parentIPs[0]);
    rootResponse.additionals = parentIPs.map(data => ({ type: 'A', name: 'ns.com', data }));
    const childAddresses = ['192.0.2.10', '192.0.2.11'];
    const firstParent = {
        flags: 0,
        authorities: [
            { type: 'NS', name: 'example.com', data: 'NS1.Example.COM.' },
            { type: 'NS', name: 'example.com', data: 'ns2.example.com' }
        ],
        additionals: childAddresses.map((data, index) => ({
            type: 'A', name: `ns${index + 1}.example.com`, data
        }))
    };
    const secondParent = {
        flags: 0,
        authorities: [
            { type: 'NS', name: 'EXAMPLE.COM.', data: 'NS2.EXAMPLE.COM.' },
            { type: 'NS', name: 'example.com.', data: 'ns1.example.com' }
        ],
        additionals: childAddresses.map((data, index) => ({
            type: 'A', name: `ns${index + 1}.example.com`, data
        }))
    };
    const responses = [
        { qname: 'com', serverIp: rootIP, qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: parentIPs[0], qType: 'NS', value: firstParent },
        { qname: 'example.com', serverIp: parentIPs[1], qType: 'NS', value: secondParent },
        ...childAddresses.map(serverIp => ({
            qname: 'example.com', serverIp, qType: 'NS', value: { flags: 1024, answers: [] }
        }))
    ];
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies(responses));

    assert.equal(result.parentNsComparison.status, 'MATCH');
    assert.deepEqual(result.parentNsComparison.groups, [{
        nsNames: ['ns1.example.com', 'ns2.example.com'],
        servers: parentIPs.map(server => ({ server, serverName: 'ns.com' }))
    }]);
});

test('親サーバーの SERVFAIL 応答は委任 NS RRset 比較の未応答として扱う', async () => {
    const rootResponse = referralResponse('com', 'ns.com', '192.0.2.2');
    rootResponse.additionals.push({ type: 'A', name: 'ns.com', data: '192.0.2.3' });
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.10') },
        {
            qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS',
            value: {
                flags: 1024,
                rcode: 'SERVFAIL',
                authorities: [{ type: 'NS', name: 'example.com', data: 'bad.example.com' }]
            }
        },
        { qname: 'example.com', serverIp: '192.0.2.10', qType: 'NS', value: { flags: 1024, answers: [] } }
    ]));

    assert.equal(result.parentNsComparison.status, 'INCOMPLETE');
    assert.equal(result.parentNsComparison.respondingServerCount, 1);
    assert.deepEqual(result.parentNsComparison.unavailableServers, [{
        server: '192.0.2.3',
        serverName: 'ns.com',
        error: 'SERVFAIL',
        detail: '親サーバーが予期しない DNS 応答を返しました (rcode: SERVFAIL)。'
    }]);
});

test('NS の IP アドレス未取得時の情報と CNAME 入力で使う祖先の情報を保持する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            flags: 0, authorities: [{ type: 'NS', name: 'example.com', data: 'ns.example.net' }], additionals: []
        } }
    ]);
    const result = await getZoneApex('example.com', new Map(), dependencies);
    assert.equal(result.hasZoneApexLookupFailure, true);
    assert.equal(result.parentGlueInfos.length, 1);
    assert.equal(result.parentGlueInfos[0].server, '192.0.2.2');
    assert.deepEqual(result.parentGlueInfos[0].records, []);
    const alias = await getZoneApex('alias.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'alias.com', serverIp: '192.0.2.2', qType: 'NS', value: { flags: 1024, answers: [{ type: 'CNAME', name: 'alias.com', data: 'example.net' }] } },
        { qname: 'alias.com', serverIp: '192.0.2.2', qType: 'SOA', value: { flags: 1024, answers: [] } }
    ]));
    assert.equal(alias.zoneApex, 'com');
    assert.equal(alias.parentGlueInfos.length, 1);
});

test('グルー情報は空・OPT のみの応答と通信失敗を区別し、親サーバーの順序を保持する', async () => {
    for (const additionals of [undefined, [], [{ type: 'OPT', name: '.', options: [] }]]) {
        const result = await traceDomain('example.com', ['192.0.2.1'], new Map(), null, 1, [], {},
            createTraceTestDependencies({
                '192.0.2.1': { flags: 0, authorities: [], additionals }
            }));
        assert.deepEqual(result[0].glueInfo.records, []);
    }
    const result = await traceDomain('example.com', ['192.0.2.1', '192.0.2.2', '192.0.2.3'],
        new Map(), null, 1, [], {}, {
            queryDirectlyUDP: async (domain, server) => {
                if (server === '192.0.2.1') return { error: 'TIMEOUT' };
                if (server === '192.0.2.2') await new Promise(resolve => setTimeout(resolve, 10));
                return { flags: 0, authorities: [], additionals: [{ type: 'TXT', name: domain, data: server }] };
            }
        });
    assert.equal(result[0].glueInfo, undefined);
    assert.equal(result[1].glueInfo.server, '192.0.2.2');
    assert.equal(result[2].glueInfo.server, '192.0.2.3');
});

test('CNAME は上位ゾーンで検査を続け、DNAME は探索を終了する', async (t) => {
    for (const record of [
        { type: 'CNAME', data: 'target.example.net', status: 'CNAME_FOUND' },
        { type: 'DNAME', data: 'target.example.net', status: 'DNAME_FOUND' }
    ]) {
        await t.test(record.type, async () => {
            const dependencies = createZoneApexTestDependencies([
                { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
                {
                    qname: 'alias.example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                        flags: 1024,
                        answers: [{ type: record.type, name: 'alias.example.com', data: record.data }],
                        authorities: []
                    }
                },
                ...(record.type === 'CNAME' ? [
                    { qname: 'alias.example.com', serverIp: '192.0.2.3', qType: 'SOA', value: { flags: 1024, answers: [] } }
                ] : [])
            ]);

            const result = await getZoneApex('alias.example.com', new Map(), dependencies);
            assert.equal(result.hasCnameOrDname, record.type === 'DNAME');
            assert.equal(result.zoneApex, record.type === 'CNAME' ? 'example.com' : '');
            assert.deepEqual(result.explorationLogs.map(log => log.status), [
                'FOLLOW_DELEGATION',
                'FOLLOW_DELEGATION',
                ...(record.type === 'CNAME' ? ['CNAME_OBSERVED', 'ZONE_CANDIDATE_FOUND'] : [record.status])
            ]);
        });
    }
});

test('非権威応答の CNAME は記録し上位ゾーンの検査を続ける', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'jp', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('jp', 'ns.jp', '192.0.2.2') },
        { qname: 'co.jp', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('co.jp', 'ns.co.jp', '192.0.2.3') },
        { qname: 'tv-asahi.co.jp', serverIp: '192.0.2.3', qType: 'NS', value: referralResponse('tv-asahi.co.jp', 'ns.tv-asahi.co.jp', '192.0.2.4') },
        {
            qname: 'news.tv-asahi.co.jp', serverIp: '192.0.2.4', qType: 'NS', value: {
                flags: 0,
                answers: [{ type: 'CNAME', name: 'news.tv-asahi.co.jp', data: 'n.sni.global.fastly.net' }],
                authorities: []
            }
        },
        { qname: 'news.tv-asahi.co.jp', serverIp: '192.0.2.4', qType: 'SOA', value: { flags: 0, answers: [] } }
    ]);

    const result = await getZoneApex('news.tv-asahi.co.jp', new Map(), dependencies);

    assert.equal(result.hasCnameOrDname, false);
    assert.equal(result.zoneApex, 'tv-asahi.co.jp');
    assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
});

test('A レコード応答では直前に委任されたゾーンを頂点として確定する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
        {
            qname: 'host.example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'A', name: 'host.example.com', data: '192.0.2.10' }],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('host.example.com', new Map(), dependencies);

    assert.equal(result.zoneApex, 'example.com');
    assert.equal(result.parentServerNameMap['192.0.2.2'], 'ns.com');
    assert.equal(result.hasAddressRecordWithoutDelegation, true);
    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'FOLLOW_DELEGATION',
        'ADDRESS_RECORD_FOUND',
        'ZONE_CANDIDATE_FOUND'
    ]);
});

test('委任のない権威応答でゾーン頂点探索を終了する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
        {
            qname: 'host.example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [],
                authorities: []
            }
        },
        { qname: 'host.example.com', serverIp: '192.0.2.3', qType: 'DS', value: { flags: 1024, answers: [], authorities: [] } }
    ]);

    const result = await getZoneApex('host.example.com', new Map(), dependencies);

    assert.equal(result.zoneApex, 'example.com');
    assert.equal(result.hasNoDelegationForQname, true);
    assert.equal(
        result.explorationLogs.find(log => log.status === 'NO_DELEGATION_FOR_QNAME').detail,
        'host.example.com はゾーン頂点ではないため、委任 NS は見つかりませんでした。上位ゾーンを特定できた場合は、その委任状態を確認します。'
    );
    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'FOLLOW_DELEGATION',
        'AUTHORITATIVE_NO_DELEGATION',
        'NO_DELEGATION_FOR_QNAME',
        'ZONE_CANDIDATE_FOUND'
    ]);
});

test('ゾーン頂点探索は sibling glue を採用せず、名前解決できない TLD 委任を辿らない', async () => {
    const dependencies = createZoneApexTestDependencies([
        {
            qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'com', data: 'l.gtld-servers.net' }],
                additionals: [{ type: 'A', name: 'l.gtld-servers.net', data: '192.0.2.2' }]
            }
        },
        { qname: 'yodobashi.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('yodobashi.com', 'ns1.yodobashi.com', '192.0.2.3') },
        {
            qname: 'yodobashi.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'NS', name: 'yodobashi.com', data: 'ns1.yodobashi.com' }],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('yodobashi.com', new Map(), dependencies);

    assert.equal(result.zoneApex, '');
    assert.equal(result.explorationLogs[0].status, 'FOLLOW_DELEGATION');
    assert.deepEqual(result.explorationLogs[0].glueIPs, []);
    assert.deepEqual(result.explorationLogs[0].fallbackAddressNotes, []);
    assert.match(result.explorationLogs[0].rfc9471, /\[l\.gtld-servers\.net: 192\.0\.2\.2\] は sibling glue ですが、本ツールの動作モードが strict glue のため採用せず、名前解決を行います。/);
    assert.equal(result.explorationLogs[1].status, 'LAME_DELEGATION_NO_NS_IP_ADDRESS');
});

test('ゾーン頂点探索は glue のない NS だけを名前解決する', async () => {
    const resolvedNames = [];
    const dependencies = {
        ...createZoneApexTestDependencies([
            { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
            {
                qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                    flags: 0,
                    answers: [],
                    authorities: [
                        { type: 'NS', name: 'example.com', data: 'ns1.example.com' },
                        { type: 'NS', name: 'example.com', data: 'ns2.external.net' }
                    ],
                    additionals: [{ type: 'A', name: 'ns1.example.com', data: '192.0.2.3' }]
                }
            },
            ...['192.0.2.3', '192.0.2.4'].map(serverIp => ({
                qname: 'example.com', serverIp, qType: 'NS', value: {
                    flags: 1024,
                    answers: [{ type: 'NS', name: 'example.com', data: 'ns1.example.com' }],
                    authorities: []
                }
            }))
        ]),
        resolveServerIPs: async name => {
            resolvedNames.push(name);
            return {
                'a.root-servers.net': ['192.0.2.1'],
                'ns2.external.net': ['192.0.2.4']
            }[name] || [];
        }
    };

    const result = await getZoneApex('example.com', new Map(), dependencies);
    const delegation = result.explorationLogs.find(log =>
        log.status === 'FOLLOW_DELEGATION' && log.nextServer?.includes('ns2.external.net')
    );

    assert.equal(result.zoneApex, 'example.com');
    assert.deepEqual(resolvedNames, ['a.root-servers.net', 'ns2.external.net']);
    assert.deepEqual(delegation.glueIPs, ['192.0.2.3']);
});

test('ゾーン頂点探索は Unrelated な ADDITIONAL アドレスを採用しない', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'jp', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('jp', 'ns.jp', '192.0.2.2') },
        {
            qname: 'example.jp', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'example.jp', data: 'ns1.example.com' }],
                additionals: [{ type: 'A', name: 'ns1.example.com', data: '192.0.2.66' }]
            }
        }
    ]);

    const result = await getZoneApex('example.jp', new Map(), dependencies);

    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'FOLLOW_DELEGATION',
        'LAME_DELEGATION_NO_NS_IP_ADDRESS'
    ]);
    assert.equal(result.zoneApex, '');
    assert.equal(result.hasZoneApexLookupFailure, true);
    assert.deepEqual(result.explorationLogs[1].glueIPs, []);
    assert.match(result.explorationLogs[1].rfc9471, /\[ns1\.example\.com: 192\.0\.2\.66\] は RFC 9499 では unrelated に分類されるため、偽装アドレスを使わせる攻撃への対策として採用せず、名前解決を行います。/);
});

test('ゾーン頂点探索で得た親ゾーン名を委任追跡に渡し、親ゾーン外のアドレスを sibling glue と誤判定しない', async () => {
    // cf1111.tcpreplay.net -> ns1111.dublin.red の委任を模したケース
    const zoneApexDependencies = createZoneApexTestDependencies([
        { qname: 'net', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('net', 'ns.net', '192.0.2.2') },
        { qname: 'example.net', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.net', 'ns1.example.net', '192.0.2.3') },
        {
            qname: 'cf.example.net', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'cf.example.net', data: 'ns.example.red' }],
                additionals: [{ type: 'A', name: 'ns.example.red', data: '192.0.2.66' }]
            }
        },
        {
            qname: 'cf.example.net', serverIp: '192.0.2.4', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'NS', name: 'cf.example.net', data: 'ns.example.red' }],
                authorities: []
            }
        },
        {
            qname: 'cf.example.net', serverIp: '192.0.2.4', qType: 'SOA', value: {
                flags: 1024,
                answers: [{ type: 'SOA', name: 'cf.example.net', data: {} }],
                authorities: []
            }
        },
        { qname: 'ns.example.red', serverIp: '192.0.2.4', qType: 'A', value: { flags: 1024, answers: [], authorities: [] } },
        { qname: 'ns.example.red', serverIp: '192.0.2.4', qType: 'AAAA', value: { flags: 1024, answers: [], authorities: [] } }
    ]);
    const dependencies = {
        ...zoneApexDependencies,
        resolveServerIPs: async (name) => ({
            'a.root-servers.net': ['192.0.2.1'],
            'ns.example.red': ['192.0.2.4']
        })[name] || null
    };
    const dnsResponseCache = new Map();

    const zoneApexInfo = await getZoneApex('cf.example.net', dnsResponseCache, dependencies);

    assert.equal(zoneApexInfo.zoneApex, 'cf.example.net');
    assert.equal(zoneApexInfo.parentZone, 'example.net');
    assert.deepEqual(zoneApexInfo.parentServerIPs, ['192.0.2.3']);

    const traceLog = await traceDomain(
        zoneApexInfo.zoneApex,
        zoneApexInfo.parentServerIPs,
        dnsResponseCache,
        null,
        1,
        [],
        {},
        dependencies,
        zoneApexInfo.parentServerNameMap,
        zoneApexInfo.parentZone
    );

    assert.equal(traceLog[0].status, 'DELEGATED');
    assert.match(traceLog[0].rfc9471, /\[ns\.example\.red: 192\.0\.2\.66\] は RFC 9499 では unrelated に分類されるため、偽装アドレスを使わせる攻撃への対策として採用せず、名前解決を行います。/);
    assert.doesNotMatch(traceLog[0].rfc9471, /sibling glue/);
});

test('中間ラベルに委任がない場合でも下位ラベルの委任を探索してゾーン頂点を確定する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'jp', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('jp', 'ns.jp', '192.0.2.2') },
        {
            qname: 'co.jp', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024,
                answers: [],
                authorities: []
            }
        },
        { qname: 'co.jp', serverIp: '192.0.2.2', qType: 'DS', value: { flags: 1024, answers: [], authorities: [] } },
        { qname: 'example.co.jp', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.co.jp', 'ns.example.co.jp', '192.0.2.3') },
        {
            qname: 'example.co.jp', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'NS', name: 'example.co.jp', data: 'ns.example.co.jp' }],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('example.co.jp', new Map(), dependencies);

    assert.equal(result.zoneApex, 'example.co.jp');
    assert.equal(result.hasNoDelegationForQname, false);
    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'AUTHORITATIVE_NO_DELEGATION',
        'FOLLOW_DELEGATION',
        'ZONE_CANDIDATE_FOUND'
    ]);
});

test('ホスト名入力（例: www.on-link.jp）でホストへの委任がない場合でも委任されたゾーンを頂点として確定する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'jp', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('jp', 'ns.jp', '192.0.2.2') },
        { qname: 'on-link.jp', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('on-link.jp', 'ns.on-link.jp', '192.0.2.3') },
        {
            qname: 'www.on-link.jp', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [],
                authorities: []
            }
        },
        { qname: 'www.on-link.jp', serverIp: '192.0.2.3', qType: 'DS', value: { flags: 1024, answers: [], authorities: [] } }
    ]);

    const result = await getZoneApex('www.on-link.jp', new Map(), dependencies);

    assert.equal(result.zoneApex, 'on-link.jp');
    assert.equal(result.hasNoDelegationForQname, true);
    assert.deepEqual(result.explorationLogs.map(log => log.status), [
        'FOLLOW_DELEGATION',
        'FOLLOW_DELEGATION',
        'AUTHORITATIVE_NO_DELEGATION',
        'NO_DELEGATION_FOR_QNAME',
        'ZONE_CANDIDATE_FOUND'
    ]);
});

test('CNAME と同時に返された委任 NS をたどり、委任先でも頂点 NS を優先する', async () => {
    const cname = { type: 'CNAME', name: 'EXAMPLE.COM.', data: 'Alias.Example.Net.' };
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            ...referralResponse('example.com', 'ns.example.com', '192.0.2.3'), answers: [cname]
        } },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
            flags: 1024, answers: [cname, { type: 'NS', name: 'EXAMPLE.COM.', data: 'ns.example.com' }]
        } }
    ]);

    const result = await getZoneApex('example.com', new Map(), dependencies);
    assert.equal(result.zoneApex, 'example.com');
    assert.equal(result.hasCnameOrDname, false);
    const warnings = result.explorationLogs.filter(log => log.status === 'CNAME_OBSERVED');
    assert.equal(warnings.length, 2);
    assert.equal(warnings[0].cnameOwner, 'example.com');
    assert.equal(warnings[0].cnameTarget, 'alias.example.net');
    assert.equal(warnings[0].cnameWithNs, false);
    assert.equal(warnings[1].cnameWithNs, true);
    assert.equal(warnings[1].serverIp, '192.0.2.3');
    assert.equal(warnings[1].parentLogId, result.explorationLogs.find(log =>
        log.status === 'FOLLOW_DELEGATION' && log.qname === 'example.com').id);
    assert.equal(result.explorationLogs.at(-1).status, 'ZONE_CANDIDATE_FOUND');
});

test('親子同居の頂点 NS を優先し、参照先の NS や SOA なら上位ゾーンを使う', async () => {
    const cname = { type: 'CNAME', name: 'example.com', data: 'alias.example.net' };
    for (const owner of ['example.com', 'alias.example.net']) {
        const dependencies = createZoneApexTestDependencies([
            { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
            { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024, answers: [{ type: 'NS', name: owner, data: 'ns.com' }, cname],
                authorities: [{ type: 'SOA', name: 'com', data: {} }]
            } },
            { qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value: { flags: 1024, answers: [] } }
        ]);
        const result = await getZoneApex('example.com', new Map(), dependencies);
        if (owner === 'example.com') {
            assert.equal(result.zoneApex, owner);
            assert.equal(result.parentDelegationUnavailable, true);
            assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
        } else {
            assert.equal(result.zoneApex, 'com');
            assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
        }
    }
});

test('問い合わせ名と異なる CNAME 所有者に頂点 NS・SOA の共存を記録しない', async () => {
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            flags: 1024,
            answers: [
                { type: 'CNAME', name: 'other.example.com', data: 'alias.example.net' },
                { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                { type: 'SOA', name: 'example.com', data: {} }
            ]
        } }
    ]));
    const cname = result.explorationLogs.find(log => log.status === 'CNAME_OBSERVED');
    assert.equal(cname.cnameOwner, 'other.example.com');
    assert.equal(cname.cnameWithNs, false);
    assert.equal(cname.cnameWithSoa, false);
});

test('CNAME に加え問い合わせ名の権威 SOA があれば、その名前を頂点として探索を続ける', async t => {
    for (const inNsResponse of [true, false]) {
        await t.test(inNsResponse ? 'NS 応答内の SOA' : 'SOA の追加問い合わせ', async () => {
            const soa = { type: 'SOA', name: 'EXAMPLE.COM.', data: {} };
            const cname = { type: 'CNAME', name: 'example.com', data: 'alias.example.net' };
            const responses = [
                { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                    flags: 1024, answers: [cname], authorities: inNsResponse ? [soa] : []
                } }
            ];
            if (!inNsResponse) responses.push({
                qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value: { flags: 1024, answers: [soa] }
            });
            const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies(responses));
            assert.equal(result.zoneApex, 'example.com');
            assert.equal(result.parentDelegationUnavailable, true);
            assert.ok(result.explorationLogs.some(log =>
                log.status === 'CNAME_OBSERVED' && log.cnameWithSoa === true));
            assert.match(result.explorationLogs.find(log => log.status === 'COLOCATED_DELEGATION').detail, /権威 SOA/);
        });
    }
});

test('探索中の SOA 照会の権威 CNAME は NS の観測と重複させず保持する', async t => {
    for (const [label, nsFlags, nsTarget, expectedCount] of [
        ['同じ権威 CNAME', 1024, 'alias.example.net', 1],
        ['同じ非権威 CNAME', 0, 'alias.example.net', 2],
        ['異なる権威 CNAME', 1024, 'other.example.net', 2]
    ]) {
        await t.test(label, async () => {
            const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
                { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                    flags: nsFlags, answers: [{ type: 'CNAME', name: 'example.com', data: nsTarget }]
                } },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value: {
                    flags: 1024, answers: [
                        { type: 'CNAME', name: 'example.com', data: 'alias.example.net' },
                        { type: 'SOA', name: 'example.com', data: {} }
                    ]
                } }
            ]));
            const observations = result.explorationLogs.filter(log => log.status === 'CNAME_OBSERVED');
            assert.equal(observations.length, expectedCount);
            assert.ok(observations.some(log => log.authoritative === true &&
                log.cnameTarget === 'alias.example.net' && log.cnameWithSoa === true));
        });
    }
});

test('SOA の所有者・権威性・回答セクションが適切でなければ上位ゾーンを使う', async t => {
    const soa = { type: 'SOA', name: 'example.com', data: {} };
    const cases = [
        ['参照先の SOA', { flags: 1024, answers: [{ ...soa, name: 'alias.example.net' }] }],
        ['非権威 SOA', { flags: 0, answers: [soa] }],
        ['SOA 問い合わせの Authority', { flags: 1024, answers: [], authorities: [soa] }],
        ['NXDOMAIN', { flags: 1024, rcode: 'NXDOMAIN', answers: [soa] }],
        ['通信失敗', { error: 'TIMEOUT' }]
    ];
    for (const [label, value] of cases) {
        await t.test(label, async () => {
            const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
                { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                    flags: 1024, answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]
                } },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value }
            ]));
            assert.equal(result.zoneApex, 'com');
            assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
            if (value.error) assert.ok(result.explorationLogs.some(log => log.status === 'NETWORK_ERROR'));
        });
    }
});

test('別の権威サーバーから SOA を得た場合も、CNAME を記録して探索を続ける', async () => {
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: {
            flags: 0,
            authorities: [
                { type: 'NS', name: 'com', data: 'ns1.com' },
                { type: 'NS', name: 'com', data: 'ns2.com' }
            ],
            additionals: [
                { type: 'A', name: 'ns1.com', data: '192.0.2.2' },
                { type: 'A', name: 'ns2.com', data: '192.0.2.3' }
            ]
        } },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            flags: 1024, answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]
        } },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: { flags: 1024, answers: [] } },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value: { error: 'TIMEOUT' } },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'SOA', value: {
            flags: 1024, answers: [{ type: 'SOA', name: 'example.com', data: {} }]
        } }
    ]));
    assert.equal(result.zoneApex, 'example.com');
    assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
    assert.ok(result.explorationLogs.some(log => log.status === 'NETWORK_ERROR'));
});

test('中間ラベルの CNAME を記録し、その先の委任を探索する', async () => {
    const result = await getZoneApex('child.alias.example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
        { qname: 'alias.example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
            flags: 1024, answers: [{ type: 'CNAME', name: 'alias.example.com', data: 'alias.example.net' }]
        } },
        { qname: 'alias.example.com', serverIp: '192.0.2.3', qType: 'SOA', value: { flags: 1024, answers: [] } },
        { qname: 'child.alias.example.com', serverIp: '192.0.2.3', qType: 'NS', value: referralResponse('child.alias.example.com', 'ns.child.alias.example.com', '192.0.2.4') },
        { qname: 'child.alias.example.com', serverIp: '192.0.2.4', qType: 'NS', value: { flags: 1024, answers: [{ type: 'NS', name: 'child.alias.example.com', data: 'ns.child.alias.example.com' }] } }
    ]));
    assert.equal(result.zoneApex, 'child.alias.example.com');
    assert.ok(result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED' && log.qname === 'alias.example.com'));
});

test('先へ進む根拠がない CNAME は探索終了として記録する', async () => {
    const result = await getZoneApex('com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: {
            flags: 1024, answers: [{ type: 'CNAME', name: 'com', data: 'example.net' }]
        } },
        { qname: 'com', serverIp: '192.0.2.1', qType: 'SOA', value: { flags: 1024, answers: [] } }
    ]));
    assert.equal(result.zoneApex, '');
    assert.equal(result.explorationLogs.at(-1).status, 'CNAME_FOUND');
});

test('DNAME と合成 CNAME を含む応答は、委任 NS があっても NS を追わずに探索を終了する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            ...referralResponse('example.com', 'ns.example.com', '192.0.2.3'),
            answers: [
                { type: 'DNAME', name: 'com', data: 'example.net' },
                { type: 'CNAME', name: 'example.com', data: 'example.example.net' }
            ]
        } }
    ]);

    const result = await getZoneApex('example.com', new Map(), dependencies);
    assert.equal(result.hasCnameOrDname, true);
    assert.equal(result.zoneApex, '');
    assert.ok(!result.explorationLogs.some(log => log.status === 'FOLLOW_DELEGATION' && log.qname === 'example.com'));
    assert.ok(!result.explorationLogs.some(log => log.status === 'CNAME_OBSERVED'));
});

test('入力名への最終委任先にある CNAME を検出する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'jp', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('jp', 'ns.jp', '192.0.2.2') },
        { qname: 'co.jp', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('co.jp', 'ns.co.jp', '192.0.2.3') },
        { qname: 'tv-asahi.co.jp', serverIp: '192.0.2.3', qType: 'NS', value: referralResponse('tv-asahi.co.jp', 'ns.d-53.tv-asahi.co.jp', '192.0.2.4') },
        { qname: 'news.tv-asahi.co.jp', serverIp: '192.0.2.4', qType: 'NS', value: referralResponse('news.tv-asahi.co.jp', 'ns.aws.news.tv-asahi.co.jp', '192.0.2.5') },
        {
            qname: 'news.tv-asahi.co.jp', serverIp: '192.0.2.5', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'CNAME', name: 'news.tv-asahi.co.jp', data: 'n.sni.global.fastly.net' }],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('news.tv-asahi.co.jp', new Map(), dependencies);

    assert.equal(result.hasCnameOrDname, false);
    assert.equal(result.zoneApex, 'news.tv-asahi.co.jp');
    const cnameLog = result.explorationLogs.find(log => log.status === 'CNAME_OBSERVED');
    assert.equal(cnameLog.cnameOwner, 'news.tv-asahi.co.jp');
    assert.equal(cnameLog.cnameTarget, 'n.sni.global.fastly.net');
    assert.equal(cnameLog.parentLogId, 'zone-apex-3');
});

test('委任先応答の CNAME が入力名と異なる場合は頂点の警告にしない', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
        {
            qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'CNAME', name: 'other.example.com', data: 'alias.example.net' }],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('example.com', new Map(), dependencies);
    const cnameLog = result.explorationLogs.find(log => log.status === 'CNAME_OBSERVED');
    assert.equal(cnameLog.qname, 'example.com');
    assert.equal(cnameLog.cnameOwner, 'other.example.com');
    assert.equal(cnameLog.cnameTarget, 'alias.example.net');
});

test('探索応答の CNAME チェーンでは問い合わせ名の所有者を優先する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        {
            qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024,
                answers: [
                    { type: 'CNAME', name: 'alias.example.net', data: 'target.example.org' },
                    { type: 'CNAME', name: 'EXAMPLE.COM.', data: 'alias.example.net' }
                ],
                authorities: []
            }
        },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'SOA', value: { flags: 1024, answers: [] } }
    ]);

    const result = await getZoneApex('example.com', new Map(), dependencies);
    const cnameLog = result.explorationLogs.find(log => log.status === 'CNAME_OBSERVED');
    assert.equal(cnameLog.qname, 'example.com');
    assert.equal(cnameLog.cnameOwner, 'example.com');
    assert.equal(cnameLog.cnameTarget, 'alias.example.net');
});

test('委任先応答の CNAME チェーンは順序によらず入力名を優先する', async t => {
    const alias = { type: 'CNAME', name: 'alias.example.net', data: 'target.example.org' };
    const delegatedName = { type: 'CNAME', name: 'EXAMPLE.COM.', data: 'alias.example.net' };
    for (const answers of [[alias, delegatedName], [delegatedName, alias]]) {
        await t.test(answers[0].name, async () => {
            const dependencies = createZoneApexTestDependencies([
                { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
                { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.3') },
                { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: { flags: 1024, answers, authorities: [] } }
            ]);

            const result = await getZoneApex('example.com', new Map(), dependencies);
            assert.equal(result.zoneApex, 'example.com');
            assert.match(result.explorationLogs.find(log => log.status === 'CNAME_OBSERVED').detail, /example\.com -> alias\.example\.net/);
        });
    }
});

test('親子同居のゾーン頂点探索ログを親子階層で保持する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        {
            qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'NS', name: 'example.com', data: 'ns.com' }],
                authorities: []
            }
        },
        {
            qname: 'www.example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024,
                answers: [],
                authorities: []
            }
        },
        { qname: 'www.example.com', serverIp: '192.0.2.2', qType: 'DS', value: { flags: 1024, answers: [], authorities: [] } }
    ]);

    const result = await getZoneApex('www.example.com', new Map(), dependencies);
    const logs = result.explorationLogs;
    const colocated = logs.find(log => log.status === 'COLOCATED_DELEGATION');
    const apex = logs.find(log => log.status === 'ZONE_CANDIDATE_FOUND');

    assert.equal(result.zoneApex, 'example.com');
    assert.equal(result.parentDelegationUnavailable, true);
    assert.ok(colocated);
    assert.ok(apex);
    assert.equal(apex.parentLogId, colocated.id);
    assert.equal(apex.parent, 'ns.com');
});

test('親子同居の後に正規の委任が続く場合、より深いゾーンカットをゾーン頂点として確定する', async () => {
    const dependencies = createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        {
            qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
                flags: 1024,
                answers: [{ type: 'NS', name: 'example.com', data: 'ns.com' }],
                authorities: []
            }
        },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'DS', value: { flags: 1024, answers: [], authorities: [] } },
        { qname: 'sub.example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('sub.example.com', 'ns.sub.example.com', '192.0.2.3') },
        {
            qname: 'sub.example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
                flags: 1024,
                answers: [],
                authorities: []
            }
        }
    ]);

    const result = await getZoneApex('sub.example.com', new Map(), dependencies);
    const statuses = result.explorationLogs.map(log => log.status);

    assert.equal(result.zoneApex, 'sub.example.com');
    assert.equal(result.parentDelegationUnavailable, false);
    assert.ok(statuses.includes('COLOCATED_DELEGATION'));
    assert.equal(statuses.at(-1), 'ZONE_CANDIDATE_FOUND');
});

test('委任追跡の基本ステータスを判定する', async () => {
    const matching = await traceDomain(
        'child.example.com',
        ['192.0.2.20'],
        new Map(),
        null,
        1,
        ['ns1.child.example.com'],
        {},
        createTraceTestDependencies({
            '192.0.2.20': {
                flags: 1024,
                answers: [{ type: 'NS', name: 'child.example.com', data: 'ns1.child.example.com' }],
                authorities: []
            }
        })
    );
    assert.equal(matching[0].status, 'SUCCESS');
    assert.equal(matching[0].nsMatch.success, true);

    const mismatch = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        ['ns1.child.example.com'],
        {},
        createTraceTestDependencies({
            '192.0.2.10': {
                flags: 1024,
                answers: [{ type: 'NS', name: 'child.example.com', data: 'ns2.child.example.com' }],
                authorities: []
            }
        })
    );
    assert.equal(mismatch[0].status, 'LAME_DELEGATION_NOT_MATCH');
    assert.equal(mismatch[0].nsMatch.success, false);
    assert.deepEqual(mismatch[0].nsMatch.parentNs, ['ns1.child.example.com']);
    assert.deepEqual(mismatch[0].nsMatch.childNs, ['ns2.child.example.com']);
});

test('親子の NS 照合は apex のレコードだけを重複のない集合として比較する', async t => {
    const zone = 'child.example.com';
    const server = '192.0.2.20';
    const ns1 = `ns1.${zone}`;
    const ns2 = `ns2.${zone}`;
    const apexNs = data => ({ type: 'NS', name: `${zone.toUpperCase()}.`, data });
    const subdomainNs = data => ({ type: 'NS', name: `sub.${zone}`, data });

    for (const { title, parent, answers, expectedParent, expectedChild, success } of [
        {
            title: 'サブドメインの NS だけでは apex の NS を補えない',
            parent: [ns1], answers: [subdomainNs(ns1)],
            expectedParent: [ns1], expectedChild: [], success: false
        },
        {
            title: '子の重複で親のみにある NS を見逃さない',
            parent: [ns1, ns2], answers: [apexNs(ns1), apexNs(ns1)],
            expectedParent: [ns1, ns2], expectedChild: [ns1], success: false
        },
        {
            title: '順序・表記・重複が異なっても apex の集合が同じなら一致する',
            parent: [ns2, ns1, `${ns2.toUpperCase()}.`],
            answers: [apexNs(`${ns1.toUpperCase()}.`), apexNs(ns1), apexNs(ns2), subdomainNs(`other.${zone}`)],
            expectedParent: [ns1, ns2], expectedChild: [ns1, ns2], success: true
        }
    ]) {
        await t.test(title, async () => {
            const [log] = await traceDomain(
                zone, [server], new Map(), '192.0.2.10', 2, parent, {},
                createTraceTestDependencies({ [server]: { flags: 1024, answers, authorities: [] } }), {}, zone
            );
            if (expectedChild.length === 0) {
                assert.equal(log.status, 'LAME_DELEGATION_NO_AUTHORITY_NS');
                assert.equal(log.nsMatch, null);
                return;
            }
            assert.equal(log.status, success ? 'SUCCESS' : 'LAME_DELEGATION_NOT_MATCH');
            assert.equal(log.nsMatch.success, success);
            assert.deepEqual(log.nsMatch.parentNs, expectedParent);
            assert.deepEqual(log.nsMatch.childNs, expectedChild);
        });
    }
});

test('委任先は対象ゾーン名の SOA を AA=1 で返す必要がある', async () => {
    const zone = 'child.example.com';
    const server = '192.0.2.20';
    const soaData = {
        mname: 'ns1.child.example.com',
        rname: 'hostmaster.child.example.com',
        serial: 2026120701,
        refresh: 3600,
        retry: 600,
        expire: 1209600,
        minimum: 300
    };
    const nsResponse = {
        flags: 1024,
        answers: [{ type: 'NS', name: zone, data: 'ns1.child.example.com' }],
        authorities: []
    };
    const runTrace = async soaResponse => traceDomain(
        zone,
        [server],
        new Map(),
        '192.0.2.10',
        2,
        ['ns1.child.example.com'],
        {},
        {
            queryDirectlyUDP: async (name, serverIp, cache, qType) => {
                assert.equal(name, zone);
                assert.equal(serverIp, server);
                return qType === 'SOA' ? soaResponse : nsResponse;
            }
        },
        {},
        zone
    );

    const authoritativeSoa = await runTrace({
        flags: 1024,
        answers: [{ type: 'SOA', name: 'CHILD.EXAMPLE.COM.', ttl: 3600, data: soaData }]
    });
    assert.equal(authoritativeSoa[0].status, 'SUCCESS');
    assert.equal(authoritativeSoa[0].soaMatch.success, true);
    assert.equal(authoritativeSoa[0].soaMatch.owner, zone);
    assert.equal(authoritativeSoa[0].soaMatch.ownerMatch, true);
    assert.equal(authoritativeSoa[0].soaMatch.record.owner, zone);
    assert.equal(authoritativeSoa[0].soaMatch.record.serial, 2026120701);
    assert.equal(authoritativeSoa[0].soaMatch.record.ttl, 3600);
    assert.equal(authoritativeSoa[0].soaMatch.msg, undefined);

    for (const soaResponse of [
        { flags: 0, answers: [{ type: 'SOA', name: zone, data: {} }] },
        { flags: 1024, answers: [] }
    ]) {
        const result = await runTrace(soaResponse);
        assert.equal(result[0].status, 'LAME_DELEGATION_NO_AUTHORITY_SOA');
        assert.equal(result[0].soaMatch.success, false);
        assert.equal(result[0].soaMatch.failure.status, 'LAME_DELEGATION_NO_AUTHORITY_SOA');
        assert.equal(typeof result[0].soaMatch.authoritative, 'boolean');
        assert.equal(typeof result[0].soaMatch.soaPresent, 'boolean');
    }

    const authorityRecords = [
        { type: 'SOA', name: 'EXAMPLE.COM.', data: soaData },
        { type: 'SOA', name: 'example.com', data: soaData },
        { type: 'SOA', name: zone, data: soaData },
        { type: 'SOA', name: '.', data: soaData },
        { type: 'NS', name: 'other.example.com', data: 'ns.example.com' }
    ];
    const otherAuthoritySoa = await runTrace({ flags: 1024, answers: [], authorities: authorityRecords });
    assert.equal(otherAuthoritySoa[0].soaMatch.failure.status, 'LAME_DELEGATION_NO_AUTHORITY_SOA');
    assert.equal(otherAuthoritySoa[0].soaMatch.soaPresent, false);
    assert.equal(otherAuthoritySoa[0].soaMatch.record, null);
    assert.deepEqual(otherAuthoritySoa[0].soaMatch.otherAuthoritySoaOwners, ['example.com', '.']);
    const nonAuthoritativeSoa = await runTrace({ flags: 0, answers: [], authorities: authorityRecords });
    assert.equal(nonAuthoritativeSoa[0].soaMatch.otherAuthoritySoaOwners, undefined);
    const apexSoa = await runTrace({
        flags: 1024, answers: [{ type: 'SOA', name: zone, data: soaData }], authorities: authorityRecords
    });
    assert.equal(apexSoa[0].status, 'SUCCESS');
    assert.equal(apexSoa[0].soaMatch.otherAuthoritySoaOwners, undefined);
    const onlyApexAuthoritySoa = await runTrace({
        flags: 1024, answers: [], authorities: [{ type: 'SOA', name: zone, data: soaData }]
    });
    assert.equal(onlyApexAuthoritySoa[0].soaMatch.otherAuthoritySoaOwners, undefined);

    const wrongOwner = await runTrace({
        flags: 1024,
        answers: [{ type: 'SOA', name: 'other.example.com', data: soaData }]
    });
    assert.equal(wrongOwner[0].status, 'LAME_DELEGATION_SOA_OWNER_MISMATCH');
    assert.equal(wrongOwner[0].soaMatch.success, false);
    assert.equal(wrongOwner[0].soaMatch.owner, 'other.example.com');
    assert.equal(wrongOwner[0].soaMatch.ownerMatch, false);
    assert.equal(wrongOwner[0].soaMatch.failure.status, 'LAME_DELEGATION_SOA_OWNER_MISMATCH');
    assert.equal(wrongOwner[0].soaMatch.record.owner, 'other.example.com');
    assert.equal(wrongOwner[0].soaMatch.record.serial, soaData.serial);

    const mixedOwners = await runTrace({
        flags: 1024,
        answers: [
            { type: 'SOA', name: 'other.example.com', data: soaData },
            { type: 'SOA', name: zone, data: soaData }
        ]
    });
    assert.equal(mixedOwners[0].status, 'SUCCESS');
    assert.equal(mixedOwners[0].soaMatch.ownerMatch, true);
    assert.equal(mixedOwners[0].soaMatch.record.owner, zone);

    const nonAuthoritativeNs = await traceDomain(
        zone,
        [server],
        new Map(),
        '192.0.2.10',
        2,
        [],
        {},
        {
            queryDirectlyUDP: async () => ({ flags: 0, answers: [], authorities: [] })
        },
        {},
        zone
    );
    assert.equal(nonAuthoritativeNs[0].status, 'LAME_DELEGATION_NO_AUTHORITY_SOA');
    assert.equal(nonAuthoritativeNs[0].soaMatch.success, false);
});

test('SOA Owner 不一致のレコードは権威サーバー間の SOA 比較に含めない', async () => {
    const zone = 'child.example.com';
    const servers = ['192.0.2.20', '192.0.2.21'];
    const soaData = {
        mname: 'ns1.child.example.com',
        rname: 'hostmaster.child.example.com',
        serial: 2026120701,
        refresh: 3600,
        retry: 600,
        expire: 1209600,
        minimum: 300
    };
    const runTrace = async owners => traceDomain(
        zone,
        servers,
        new Map(),
        '192.0.2.10',
        2,
        [],
        {},
        {
            queryDirectlyUDP: async (name, serverIp, cache, qType) => qType === 'SOA'
                ? { flags: 1024, answers: [{ type: 'SOA', name: owners[serverIp], ttl: 3600, data: soaData }] }
                : { flags: 1024, answers: [{ type: 'NS', name: zone, data: 'ns1.child.example.com' }], authorities: [] }
        },
        {},
        zone
    );

    const oneWrong = await runTrace({ [servers[0]]: zone, [servers[1]]: 'other.example.com' });
    assert.deepEqual(oneWrong.map(log => log.status), ['SUCCESS', 'LAME_DELEGATION_SOA_OWNER_MISMATCH']);
    assert.ok(oneWrong.every(log => log.soaMatch.comparisonStatus === 'INCOMPLETE' && log.soaMatch.comparedCount === 1));

    const allWrong = await runTrace({ [servers[0]]: 'other.example.com', [servers[1]]: 'other.example.com' });
    assert.deepEqual(allWrong.map(log => log.status), Array(2).fill('LAME_DELEGATION_SOA_OWNER_MISMATCH'));
    assert.ok(allWrong.every(log => log.soaMatch.comparisonStatus === 'INCOMPLETE' && log.soaMatch.comparedCount === 0));
});

test('委任先間で SOA 内容、シリアル番号、TTL を比較する', async () => {
    const zone = 'child.example.com';
    const servers = ['192.0.2.20', '192.0.2.21'];
    const soaData = {
        mname: 'ns1.child.example.com',
        rname: 'hostmaster.child.example.com',
        serial: 2026120701,
        refresh: 3600,
        retry: 600,
        expire: 1209600,
        minimum: 300
    };
    const runTrace = async (soaRecords, targetServers = servers, nsTimeoutServers = []) => traceDomain(
        zone,
        targetServers,
        new Map(),
        '192.0.2.10',
        2,
        [],
        {},
        {
            queryDirectlyUDP: async (name, serverIp, cache, qType) => nsTimeoutServers.includes(serverIp)
                ? { error: 'TIMEOUT' }
                : qType === 'SOA'
                ? {
                    flags: 1024,
                    answers: [{ type: 'SOA', name, ttl: soaRecords[serverIp].ttl, data: soaRecords[serverIp].data }]
                }
                : {
                    flags: 1024,
                    answers: [{ type: 'NS', name: zone, data: 'ns1.child.example.com' }],
                    authorities: []
                }
        },
        {},
        zone
    );

    const matching = await runTrace(Object.fromEntries(servers.map(server => [
        server, { data: { ...soaData }, ttl: 3600 }
    ])));
    assert.deepEqual(matching.map(log => log.status), ['SUCCESS', 'SUCCESS']);
    assert.ok(matching.every(log => log.soaMatch.success));
    assert.ok(matching.every(log => log.soaMatch.comparisonStatus === 'MATCH' && log.soaMatch.totalCount === 2));

    for (const differingRecord of [
        { data: { ...soaData, serial: soaData.serial + 1 }, ttl: 3600 },
        { data: { ...soaData, refresh: soaData.refresh + 1 }, ttl: 3600 },
        { data: { ...soaData }, ttl: 1800 }
    ]) {
        const mismatching = await runTrace({
            [servers[0]]: { data: { ...soaData }, ttl: 3600 },
            [servers[1]]: differingRecord
        });
        assert.deepEqual(mismatching.map(log => log.status), [
            'LAME_DELEGATION_SOA_MISMATCH', 'LAME_DELEGATION_SOA_MISMATCH'
        ]);
        assert.ok(mismatching.every(log => !log.soaMatch.success));
        assert.ok(mismatching.every(log => log.soaMatch.comparisonStatus === 'MISMATCH' && log.soaMatch.comparedCount === 2));
    }

    const incomplete = await runTrace({
        [servers[0]]: { data: { ...soaData, minimum: undefined }, ttl: 3600 },
        [servers[1]]: { data: { ...soaData }, ttl: 3600 }
    });
    assert.deepEqual(incomplete.map(log => log.status), [
        'SOA_COMPARISON_INCOMPLETE', 'SUCCESS'
    ]);
    assert.ok(incomplete.every(log => !log.soaMatch.success));
    assert.ok(incomplete.every(log => log.soaMatch.comparisonStatus === 'INCOMPLETE'));

    const timeoutServer = '192.0.2.22';
    const targetsWithTimeout = [...servers, timeoutServer];
    const matchingWithTimeout = await runTrace({
        [servers[0]]: { data: { ...soaData }, ttl: 3600 },
        [servers[1]]: { data: { ...soaData }, ttl: 3600 }
    }, targetsWithTimeout, [timeoutServer]);
    assert.ok(matchingWithTimeout.slice(0, 2).every(log =>
        log.soaMatch.comparisonStatus === 'INCOMPLETE'
    ));

    const oneSoaAndTimeout = await runTrace({
        [servers[0]]: { data: { ...soaData }, ttl: 3600 }
    }, servers, [servers[1]]);
    assert.equal(oneSoaAndTimeout[0].soaMatch.comparisonStatus, 'INCOMPLETE');

    const mismatchWithTimeout = await runTrace({
        [servers[0]]: { data: { ...soaData }, ttl: 3600 },
        [servers[1]]: { data: { ...soaData, serial: soaData.serial + 1 }, ttl: 3600 }
    }, targetsWithTimeout, [timeoutServer]);
    assert.ok(mismatchWithTimeout.slice(0, 2).every(log =>
        log.soaMatch.comparisonStatus === 'MISMATCH_INCOMPLETE' &&
        log.soaMatch.comparedCount === 2 && log.soaMatch.totalCount === 3
    ));
});

test('委任追跡は DNS クエリに AbortSignal を渡す', async () => {
    const controller = new AbortController();
    const querySignals = [];
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.20'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            signal: controller.signal,
            queryDirectlyUDP: async (domain, serverIp, cache, qType, options) => {
                querySignals.push(options.signal);
                return {
                    flags: 1024,
                    answers: [{ type: 'NS', name: domain, data: 'ns1.child.example.com' }],
                    authorities: []
                };
            }
        }
    );

    assert.equal(result[0].status, 'SUCCESS');
    assert.deepEqual(querySignals, [controller.signal]);
});

test('委任追跡のエラー・空応答・最大深度を記録する', async () => {
    const timeout = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({ '192.0.2.10': { error: 'TIMEOUT' } })
    );
    assert.equal(timeout[0].status, 'LAME_DELEGATION_TIMEOUT');

    const noApexNs = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({ '192.0.2.10': { flags: 1024, answers: [], authorities: [] } })
    );
    assert.equal(noApexNs[0].status, 'LAME_DELEGATION_NO_APEX_NS');

    const networkError = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({ '192.0.2.10': { error: 'SOCKET_ERROR', detail: 'connection refused' } })
    );
    assert.equal(networkError[0].status, 'NETWORK_ERROR');
    assert.match(networkError[0].detail, /SOCKET_ERROR.*connection refused/);

    const maxDepth = await traceDomain('child.example.com', [], new Map(), null, 11);
    assert.equal(maxDepth[0].status, 'LAME_DELEGATION_MAX_DEPTH');
});

test('委任先が親と同じサーバーを指し子ゾーンを提供しない場合は追跡ループを検出する', async () => {
    const queriedServers = [];
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (_domain, serverIp) => {
                queriedServers.push(serverIp);
                return {
                    flags: 0,
                    answers: [],
                    authorities: [{ type: 'NS', name: 'child.example.com', data: 'ns.child.example.com' }],
                    additionals: [{ type: 'A', name: 'ns.child.example.com', data: '192.0.2.10' }]
                };
            }
        }
    );

    assert.deepEqual(queriedServers, ['192.0.2.10']);
    assert.deepEqual(result.map(log => log.status), [
        'DELEGATED',
        'LAME_DELEGATION_NO_ZONE'
    ]);
    assert.match(result[1].detail, /サーバー自身 \(192\.0\.2\.10\) を指しています/);
});

test('委任先の一部が追跡済みなら同じ応答の他の子NSへ追跡を広げない', async () => {
    const queriedServers = [];
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (_domain, serverIp) => {
                queriedServers.push(serverIp);
                return {
                    flags: 0,
                    answers: [],
                    authorities: [
                        { type: 'NS', name: 'child.example.com', data: 'ns1.child.example.com' },
                        { type: 'NS', name: 'child.example.com', data: 'ns2.child.example.com' }
                    ],
                    additionals: [
                        { type: 'A', name: 'ns1.child.example.com', data: '192.0.2.10' },
                        { type: 'A', name: 'ns2.child.example.com', data: '192.0.2.20' }
                    ]
                };
            }
        }
    );

    assert.deepEqual(queriedServers, ['192.0.2.10']);
    assert.deepEqual(result.map(log => log.status), [
        'DELEGATED',
        'LAME_DELEGATION_NO_ZONE'
    ]);
    assert.match(result[1].detail, /192\.0\.2\.10/);
    assert.equal(result.some(log => log.status === 'LAME_DELEGATION_MAX_DEPTH'), false);
});

test('委任先が NXDOMAIN を返した場合は応答コードを警告する', async () => {
    const queriedServers = [];
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (_domain, serverIp) => {
                queriedServers.push(serverIp);
                if (serverIp === '192.0.2.10') {
                    return {
                        flags: 0,
                        answers: [],
                        authorities: [{ type: 'NS', name: 'child.example.com', data: 'ns.child.example.com' }],
                        additionals: [{ type: 'A', name: 'ns.child.example.com', data: '192.0.2.20' }]
                    };
                }
                return {
                    flags: 1024,
                    rcode: 'NXDOMAIN',
                    answers: [],
                    authorities: [{ type: 'SOA', name: 'child.example.com', data: 'ns.example.com' }]
                };
            }
        }
    );

    assert.deepEqual(queriedServers, ['192.0.2.10', '192.0.2.20']);
    assert.deepEqual(result.map(log => log.status), [
        'DELEGATED',
        'UNEXPECTED_RESPONSE'
    ]);
    assert.match(result[1].detail, /rcode: NXDOMAIN/);
});

test('ゾーン頂点探索は先行する委任応答を使いつつ、後続サーバーの異常を記録する', async () => {
    const rootResponse = referralResponse('com', 'ns.com', '192.0.2.2');
    rootResponse.additionals = ['192.0.2.2', '192.0.2.3', '192.0.2.4'].map(data => ({
        type: 'A', name: 'ns.com', data
    }));
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.10') },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: {
            flags: 1024, rcode: 'SERVFAIL', answers: [{ type: 'NS', name: 'example.com', data: 'bad.example.com' }]
        } },
        { qname: 'example.com', serverIp: '192.0.2.4', qType: 'NS', value: { error: 'TIMEOUT' } },
        { qname: 'example.com', serverIp: '192.0.2.10', qType: 'NS', value: {
            flags: 1024, rcode: 'NOERROR', answers: [{ type: 'NS', name: 'example.com', data: 'ns.example.com' }]
        } }
    ]));
    assert.equal(result.zoneApex, 'example.com');
    assert.deepEqual(result.parentServerIPs, ['192.0.2.2']);
    const unexpected = result.explorationLogs.find(log => log.status === 'UNEXPECTED_RESPONSE');
    assert.match(unexpected.detail, /192\.0\.2\.3.*rcode: SERVFAIL.*AA: true/);
    assert.match(result.explorationLogs.find(log => log.status === 'NETWORK_ERROR').detail, /192\.0\.2\.4.*TIMEOUT/);
});

test('最終委任先の探索問い合わせのエラーを記録し、ゾーン頂点の探索を続ける', async () => {
    const result = await getZoneApex('com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: referralResponse('com', 'ns.com', '192.0.2.2') },
        { qname: 'com', serverIp: '192.0.2.2', qType: 'NS', value: { error: 'TIMEOUT' } }
    ]));
    assert.equal(result.zoneApex, 'com');
    assert.match(result.explorationLogs.find(log => log.status === 'NETWORK_ERROR').detail, /192\.0\.2\.2.*TIMEOUT/);
});

test('探索中は先に受けた SERVFAIL を無視して別の委任応答を使う', async () => {
    const rootResponse = referralResponse('com', 'ns.com', '192.0.2.2');
    rootResponse.additionals.push({ type: 'A', name: 'ns.com', data: '192.0.2.3' });
    const result = await getZoneApex('example.com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: rootResponse },
        { qname: 'example.com', serverIp: '192.0.2.2', qType: 'NS', value: {
            flags: 1024, rcode: 'SERVFAIL', answers: [], authorities: []
        } },
        { qname: 'example.com', serverIp: '192.0.2.3', qType: 'NS', value: referralResponse('example.com', 'ns.example.com', '192.0.2.10') },
        { qname: 'example.com', serverIp: '192.0.2.10', qType: 'NS', value: { flags: 1024, rcode: 'NOERROR', answers: [] } }
    ]));
    assert.equal(result.zoneApex, 'example.com');
    assert.deepEqual(result.parentServerIPs, ['192.0.2.3']);
    assert.match(result.explorationLogs.find(log => log.status === 'UNEXPECTED_RESPONSE').detail, /rcode: SERVFAIL/);
    assert.equal(result.explorationLogs.some(log => log.status === 'AUTHORITATIVE_NO_DELEGATION'), false);
});

test('同居ゾーン確認の DS 問い合わせエラーを探索ログに記録する', async () => {
    const result = await getZoneApex('com', new Map(), createZoneApexTestDependencies([
        { qname: 'com', serverIp: '192.0.2.1', qType: 'NS', value: { flags: 1024, rcode: 'NOERROR', answers: [] } },
        { qname: 'com', serverIp: '192.0.2.1', qType: 'DS', value: { error: 'TIMEOUT' } }
    ]));
    assert.match(result.explorationLogs.find(log => log.status === 'NETWORK_ERROR').detail, /qtype: DS.*TIMEOUT/);
});

test('委任追跡では SERVFAIL や REFUSED を AA と回答内容に関係なく警告する', async () => {
    for (const rcode of ['SERVFAIL', 'REFUSED']) {
        for (const flags of [0, 1024]) {
            const result = await traceDomain('example.com', ['192.0.2.1'], new Map(), null, 1, [], {},
                createTraceTestDependencies({
                    '192.0.2.1': {
                        flags, rcode,
                        answers: [{ type: 'NS', name: 'example.com', data: 'ns.example.com' }],
                        authorities: [{ type: 'NS', name: 'example.com', data: 'ns.example.com' }]
                    }
                }));
            assert.deepEqual(result.map(log => log.status), ['UNEXPECTED_RESPONSE']);
            assert.match(result[0].detail, new RegExp(`rcode: ${rcode}`));
        }
    }
});

test('複数の委任先 NS は並列に問い合わせ、タイムアウト待ちを累積しない', async () => {
    const queryDelayMs = 30;
    const startedAt = Date.now();
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10', '192.0.2.11', '192.0.2.12'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async () => {
                await new Promise(resolve => setTimeout(resolve, queryDelayMs));
                return { error: 'TIMEOUT' };
            }
        }
    );

    assert.equal(result.length, 3);
    assert.ok(Date.now() - startedAt < queryDelayMs * 2, '委任先 NS への問い合わせは並列に実行される');
    assert.deepEqual(result.map(log => log.status), [
        'LAME_DELEGATION_TIMEOUT',
        'LAME_DELEGATION_TIMEOUT',
        'LAME_DELEGATION_TIMEOUT'
    ]);
});

test('委任先の IP アドレスがない場合は追跡不能として記録する', async () => {
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({
            '192.0.2.10': {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'child.example.com', data: 'ns1.child.example.com' }],
                additionals: []
            }
        })
    );

    assert.deepEqual(result.map(log => log.status), [
        'DELEGATED',
        'LAME_DELEGATION_NO_NS_IP_ADDRESS'
    ]);
});

test('委任追跡は sibling glue を採用せず次サーバへ進まない', async () => {
    const result = await traceDomain(
        'yodobashi.com',
        ['192.0.2.1'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({
            '192.0.2.1': {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'com', data: 'l.gtld-servers.net' }],
                additionals: [{ type: 'A', name: 'l.gtld-servers.net', data: '192.0.2.2' }]
            },
            '192.0.2.2': {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'yodobashi.com', data: 'ns1.yodobashi.com' }],
                additionals: [{ type: 'A', name: 'ns1.yodobashi.com', data: '192.0.2.3' }]
            },
            '192.0.2.3': {
                flags: 1024,
                answers: [{ type: 'NS', name: 'yodobashi.com', data: 'ns1.yodobashi.com' }],
                authorities: []
            }
        }, {
            'ns1.yodobashi.com': ['192.0.2.3']
        })
    );

    assert.deepEqual(result.map(log => log.status), ['DELEGATED', 'LAME_DELEGATION_NO_NS_IP_ADDRESS']);
    assert.match(result[0].rfc9471, /\[l\.gtld-servers\.net: 192\.0\.2\.2\] は sibling glue ですが、本ツールの動作モードが strict glue のため採用せず、名前解決を行います。/);
    assert.deepEqual(result[0].nsAddressResolutions, [{ nsName: 'l.gtld-servers.net', resolvedIps: [], status: 'FAILED' }]);
    assert.deepEqual(result[0].fallbackAddressNotes, []);
    assert.doesNotMatch(result[0].detail, /ADDITIONAL SECTION/);
});

test('委任追跡は Unrelated な ADDITIONAL アドレスを採用しない', async () => {
    const result = await traceDomain(
        'example.jp',
        ['192.0.2.1'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (domain, serverIp, cache, qType) => {
                if (qType === 'SOA') {
                    return {
                        flags: 1024,
                        answers: [{ type: 'SOA', name: domain, data: {} }],
                        authorities: []
                    };
                }
                if (serverIp === '192.0.2.1') {
                    return {
                        flags: 0,
                        answers: [],
                        authorities: [{ type: 'NS', name: 'jp', data: 'ns.jp' }],
                        additionals: [{ type: 'A', name: 'ns.jp', data: '192.0.2.2' }]
                    };
                }
                assert.equal(serverIp, '192.0.2.2', 'Unrelated な ADDITIONAL の IP アドレスに問い合わせてはいけません');
                return {
                    flags: 0,
                    answers: [],
                    authorities: [{ type: 'NS', name: 'example.jp', data: 'ns1.example.com' }],
                    additionals: [{ type: 'A', name: 'ns1.example.com', data: '192.0.2.66' }]
                };
            }
        }
    );

    assert.deepEqual(result.map(log => log.status), ['DELEGATED', 'DELEGATED', 'LAME_DELEGATION_NO_NS_IP_ADDRESS']);
    assert.match(result[1].rfc9471, /\[ns1\.example\.com: 192\.0\.2\.66\] は RFC 9499 では unrelated に分類されるため、偽装アドレスを使わせる攻撃への対策として採用せず、名前解決を行います。/);
});

test('委任追跡はゾーン外 ADDITIONAL アドレスより NS 名の名前解決結果を優先する', async () => {
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.1'],
        new Map(),
        null,
        1,
        [],
        {},
        createTraceTestDependencies({
            '192.0.2.1': {
                flags: 0,
                answers: [],
                authorities: [{ type: 'NS', name: 'child.example.com', data: 'ns1.example.net' }],
                additionals: [{ type: 'A', name: 'ns1.example.net', data: '192.0.2.2' }]
            },
            '192.0.2.3': {
                flags: 1024,
                answers: [{ type: 'NS', name: 'child.example.com', data: 'ns1.example.net' }],
                authorities: []
            }
        }, {
            'ns1.example.net': ['192.0.2.3']
        })
    );

    assert.deepEqual(result.map(log => log.status), ['DELEGATED', 'SUCCESS']);
    assert.equal(result[1].server, '192.0.2.3');
    assert.equal(result[1].serverName, 'ns1.example.net');
    assert.deepEqual(result[0].nsAddressResolutions, [{ nsName: 'ns1.example.net', resolvedIps: ['192.0.2.3'], status: 'RESOLVED' }]);
    assert.deepEqual(result[0].fallbackAddressNotes, []);
});

test('委任先の glue と権威 NS が一致すれば SUCCESS になる', async () => {
    const nsName = 'ns1.child.example.com';
    const childServer = '192.0.2.20';
    const dependencies = createTraceTestDependencies({
        '192.0.2.10': referralResponse('child.example.com', nsName, childServer),
        [childServer]: {
            flags: 1024,
            answers: [{ type: 'NS', name: 'child.example.com', data: nsName }]
        }
    });
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.10'],
        new Map(),
        null,
        1,
        [],
        {},
        {
            ...dependencies,
            queryDirectlyUDP: async (name, ip, cache, type) => type === 'A' || type === 'AAAA'
                ? { flags: 1024, answers: type === 'A' ? [{ type, name, data: childServer }] : [] }
                : dependencies.queryDirectlyUDP(name, ip, cache, type)
        }
    );

    assert.deepEqual(result.map(log => log.status), ['DELEGATED', 'SUCCESS']);
    assert.equal(result[1].server, '192.0.2.20');
    assert.equal(result[1].serverName, 'ns1.child.example.com');
    assert.equal(result[1].nsMatch.success, true);
    assert.equal(result[1].glueMatches[0].success, true);
    assert.deepEqual(result[0].fallbackAddressNotes, []);
});

test('Glue 比較には子ゾーンの権威応答を使う', async () => {
    const result = await traceDomain(
        'child.example.com',
        ['192.0.2.20'],
        new Map(),
        null,
        1,
        ['ns1.child.example.com'],
        { 'ns1.child.example.com': ['192.0.2.20'] },
        {
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (name, serverIp, cache, type) => {
                assert.equal(serverIp, '192.0.2.20');
                if (type === 'NS') {
                    return {
                        flags: 1024,
                        answers: [{ type: 'NS', name: 'child.example.com', data: 'ns1.child.example.com' }],
                        authorities: []
                    };
                }
                return {
                    flags: 1024,
                    answers: type === 'A'
                        ? [{ type: 'A', name, data: '192.0.2.20' }]
                        : [],
                    authorities: []
                };
            }
        }
    );

    assert.equal(result[0].status, 'SUCCESS');
    assert.equal(result[0].glueMatches[0].success, true);
});

test('A/AAAA の取得は並列で実行し重複・別名の回答を除いて Glue を比較する', async () => {
    const cache = new Map();
    const controller = new AbortController();
    const policy = ip => ip === '192.0.2.20';
    const budget = { remaining: 3, exhausted: false };
    const pending = new Map();
    const calls = [];
    const result = await traceDomain('child.example.com', ['192.0.2.20'], cache,
        null, 1, ['ns1.child.example.com'],
        { 'ns1.child.example.com': ['192.0.2.20', '2001:db8::20'] }, {
            signal: controller.signal,
            isAllowedServerIP: policy,
            queryBudget: budget,
            resolveServerIPs: async () => assert.fail('直接取得を優先する'),
            queryDirectlyUDP: async (name, ip, receivedCache, type, options) => {
                assert.equal(ip, '192.0.2.20');
                assert.equal(receivedCache, cache);
                assert.equal(options.signal, controller.signal);
                assert.equal(options.isAllowedServerIP, policy);
                assert.equal(options.queryBudget, budget);
                // このモックでは各呼び出しが1送信に対応する。
                budget.remaining--;
                calls.push(type);
                if (type === 'NS') return {
                    flags: 1024,
                    answers: [{ name: 'child.example.com', type, data: 'ns1.child.example.com' }]
                };
                return new Promise(resolve => {
                    pending.set(type, resolve);
                    if (pending.size !== 2) return;
                    for (const [qType, finish] of pending) {
                        const data = qType === 'A' ? '192.0.2.20' : '2001:db8::20';
                        finish({ flags: 1024, answers: [
                            { name: 'NS1.Child.Example.COM.', type: qType, data },
                            { name, type: qType, data },
                            { name: 'other.example.com', type: qType, data: '192.0.2.99' }
                        ] });
                    }
                });
            }
        });
    assert.deepEqual(calls, ['NS', 'A', 'AAAA']);
    assert.equal(budget.remaining, 0);
    assert.equal(budget.exhausted, false);
    assert.equal(result[0].status, 'SUCCESS');
    assert.equal(result[0].glueMatches[0].success, true);
});

test('A/AAAA の取得でも予算超過時は送信せず比較不完全とする', async () => {
    const budget = { remaining: 2, exhausted: false };
    const calls = [];
    const result = await traceDomain('child.example.com', ['192.0.2.20'], new Map(),
        null, 1, ['ns1.child.example.com'],
        { 'ns1.child.example.com': ['192.0.2.20'] }, {
            queryBudget: budget,
            isAllowedServerIP: ip => ip === '192.0.2.20',
            resolveServerIPs: async () => assert.fail('取得済みのA回答を使う'),
            queryDirectlyUDP: async (name, ip, cache, type, options) => {
                assert.equal(options.queryBudget, budget);
                if (budget.remaining === 0) {
                    budget.exhausted = true;
                    return { error: 'QUERY_LIMIT_EXCEEDED' };
                }
                budget.remaining--;
                calls.push(type);
                return type === 'NS'
                    ? { flags: 1024, answers: [{ name, type, data: 'ns1.child.example.com' }] }
                    : { flags: 1024, answers: [{ name, type, data: '192.0.2.20' }] };
            }
        });
    assert.deepEqual(calls, ['NS', 'A']);
    assert.equal(budget.remaining, 0);
    assert.equal(budget.exhausted, true);
    assert.equal(result[0].status, 'GLUE_COMPARISON_INCOMPLETE');
    assert.deepEqual(result[0].glueMatches[0].childIps, ['192.0.2.20']);
    assert.equal(result[0].glueMatches[0].records[1].error, 'QUERY_LIMIT_EXCEEDED');
});

test('A/AAAA は途中で拒否された宛先にも送信しない', async () => {
    let allowed = true;
    const budget = { remaining: 3, exhausted: false };
    const calls = [];
    const result = await traceDomain('child.example.com', ['192.0.2.20'], new Map(),
        null, 1, ['ns1.child.example.com'],
        { 'ns1.child.example.com': ['192.0.2.20'] }, {
            queryBudget: budget,
            isAllowedServerIP: () => allowed,
            resolveServerIPs: async () => null,
            queryDirectlyUDP: async (name, ip, cache, type, options) => {
                assert.equal(options.queryBudget, budget);
                budget.remaining--;
                calls.push(type);
                allowed = false;
                return { flags: 1024, answers: [{ name, type, data: 'ns1.child.example.com' }] };
            }
        });
    assert.deepEqual(calls, ['NS']);
    assert.equal(budget.remaining, 2);
    assert.equal(result[0].status, 'GLUE_COMPARISON_INCOMPLETE');
    assert.ok(result[0].glueMatches[0].records.every(record => record.error === 'BLOCKED_ADDRESS'));
});

test('Glue 比較は A/AAAA ごとに権威応答の差分と未確認を区別する', async t => {
    const zone = 'child.example.com';
    const nsName = `ns1.${zone}`;
    const ips = ['192.0.2.20', '2001:db8::20'];
    const answer = (type, data, flags = 1024) => ({ flags, answers: [{ type, name: nsName, data }] });
    const timeout = { error: 'TIMEOUT' };
    const cases = [
        ['A は一致、AAAA はタイムアウト', answer('A', ips[0]), timeout,
            'INCOMPLETE', ['MATCH', 'INCOMPLETE'], [ips[0]], 'TIMEOUT'],
        ['非権威 A を差分としない', answer('A', '192.0.2.21', 0), answer('AAAA', ips[1]),
            'INCOMPLETE', ['INCOMPLETE', 'MATCH'], [ips[1]], 'NON_AUTHORITATIVE'],
        ['A の差分と AAAA のタイムアウトを両方保持する', answer('A', '192.0.2.21'), timeout,
            'MISMATCH_INCOMPLETE', ['MISMATCH', 'INCOMPLETE'], ['192.0.2.21'], 'TIMEOUT'],
        ['A は一致、AAAA の権威 NODATA は差分', answer('A', ips[0]), { flags: 1024, rcode: 'NOERROR', answers: [] },
            'MISMATCH', ['MATCH', 'MISMATCH'], [ips[0]], 'NODATA'],
        ['権威 NXDOMAIN は未応答ではなくアドレスなし', { flags: 1024, rcode: 'NXDOMAIN' },
            { flags: 1024, rcode: 'NXDOMAIN' }, 'MISMATCH', ['MISMATCH', 'MISMATCH'], [], 'NXDOMAIN'],
        ['双方の比較ができなければ名前解決で代用しない', timeout, timeout,
            'INCOMPLETE', ['INCOMPLETE', 'INCOMPLETE'], null, 'TIMEOUT']
    ];
    for (const [title, a, aaaa, status, familyStatuses, childIps, reason] of cases) {
        await t.test(title, async () => {
            const [log] = await traceDomain(zone, [ips[0]], new Map(), null, 1, [nsName], { [nsName]: ips }, {
                resolveServerIPs: async () => assert.fail('名前解決結果を権威応答の代わりにしない'),
                queryDirectlyUDP: async (name, ip, cache, type) => type === 'NS'
                    ? { flags: 1024, answers: [{ type, name: zone, data: nsName }] }
                    : type === 'A' ? a : aaaa
            });
            assert.equal(log.status, status === 'INCOMPLETE' ? 'GLUE_COMPARISON_INCOMPLETE' : 'LAME_DELEGATION_NOT_MATCH');
            assert.equal(log.glueMatches[0].status, status);
            assert.deepEqual(log.glueMatches[0].childIps, childIps);
            assert.deepEqual(log.glueMatches[0].records.map(record => record.status), familyStatuses);
            assert.ok(log.glueMatches[0].records.some(record => (record.error || record.negative) === reason));
        });
    }
});

test('同じアドレスを Glue に持つ NS 名は、それぞれ委任先の権威応答と照合する', async () => {
    const zone = 'child.example.com';
    const serverIp = '192.0.2.20';
    const nsNames = [`ns1.${zone}`, `ns2.${zone}`];
    const [log] = await traceDomain(zone, [serverIp], new Map(), null, 1, nsNames,
        Object.fromEntries(nsNames.map(nsName => [nsName, [serverIp]])), {
            resolveServerIPs: async () => assert.fail('名前解決結果を権威応答の代わりにしない'),
            queryDirectlyUDP: async (name, ip, cache, type) => {
                if (type === 'NS') return { flags: 1024, answers: nsNames.map(data => ({ type, name: zone, data })) };
                // 子の権威データでは ns2 だけが親の Glue と異なるアドレスを持つ
                const data = name === nsNames[0] ? serverIp : '192.0.2.99';
                return { flags: 1024, rcode: 'NOERROR', answers: type === 'A' ? [{ type, name, data }] : [] };
            }
        });

    assert.equal(log.status, 'LAME_DELEGATION_NOT_MATCH');
    assert.deepEqual(log.glueMatches.map(({ nsName, status }) => [nsName, status]), [
        [nsNames[0], 'MATCH'],
        [nsNames[1], 'MISMATCH']
    ]);
});

test('委任先がゾーンを提供していない応答だけを lame delegation として示す', async t => {
    const zone = 'child.example.com';
    const cases = [
        ['委任先の REFUSED', 2, { rcode: 'REFUSED', flags: 0 }, 'REFUSED'],
        ['委任先の権威のない応答', 2, { rcode: 'NOERROR', flags: 0, answers: [], authorities: [] }, 'NOT_AUTHORITATIVE'],
        ['委任先の権威応答', 2, { rcode: 'NOERROR', flags: 1024, answers: [{ type: 'NS', name: zone, data: `ns1.${zone}` }] }, undefined],
        ['親サーバーの REFUSED', 1, { rcode: 'REFUSED', flags: 0 }, undefined]
    ];
    for (const [title, depth, response, expected] of cases) {
        await t.test(title, async () => {
            const [log] = await traceDomain(zone, ['192.0.2.20'], new Map(), null, depth, [], {}, {
                resolveServerIPs: async () => null,
                queryDirectlyUDP: async (name, ip, cache, type) => type === 'NS'
                    ? response : { rcode: 'NOERROR', flags: 1024, answers: [] }
            }, {}, zone);
            assert.equal(log.lameDelegation, expected);
        });
    }
});

test('NS・SOA の問い合わせを EDNS なしで再試行したサーバーを EDNS 非対応として示す', async t => {
    const zone = 'child.example.com';
    for (const [title, fallbackType, expected] of [['NS', 'NS', true], ['SOA', 'SOA', true], ['再試行なし', null, undefined]]) {
        await t.test(title, async () => {
            const [log] = await traceDomain(zone, ['192.0.2.20'], new Map(), null, 2, [], {}, {
                resolveServerIPs: async () => null,
                queryDirectlyUDP: async (name, ip, cache, type) => ({
                    rcode: 'NOERROR', flags: 1024,
                    answers: type === 'NS' ? [{ type, name: zone, data: `ns1.${zone}` }] : [],
                    ...(type === fallbackType ? { retryWithoutEdns: true } : {})
                })
            }, {}, zone);
            assert.equal(log.ednsFallback, expected);
        });
    }
});
test('NS タイムアウトの診断にトランスポート・UDP 送信回数・キャッシュ再利用を示す', async () => {
    const trace = response => traceDomain('child.example.com', ['192.0.2.20'], new Map(), null, 1, [], {}, {
        resolveServerIPs: async () => null,
        queryDirectlyUDP: async () => response
    });

    const retried = await trace({ error: 'TIMEOUT', transport: 'udp', udpAttempts: 3 });
    assert.equal(retried[0].status, 'LAME_DELEGATION_TIMEOUT');
    assert.equal(retried[0].detail, 'UDP での NS 問い合わせがタイムアウトしました。 (UDP 送信: 3 回)');

    const cached = await trace({ error: 'TIMEOUT', transport: 'udp', udpAttempts: 3, isCached: true });
    assert.equal(cached[0].detail, 'UDP での NS 問い合わせがタイムアウトしました。 (UDP 送信: 3 回) (キャッシュした結果を再利用)');

    const single = await trace({ error: 'TIMEOUT' });
    assert.equal(single[0].detail, 'NS 問い合わせがタイムアウトしました。');

    const fallback = await trace({ error: 'TIMEOUT', transport: 'tcp', retryFrom: 'udp-truncated', udpAttempts: 2, isCached: true });
    assert.equal(fallback[0].detail, 'UDP 応答が切り詰められ、TCP に切り替えた NS 問い合わせがタイムアウトしました。 (UDP 送信: 2 回) (キャッシュした結果を再利用)');
});

test('SOA のタイムアウトは追跡の結果に記録し、独立した TCP 応答確認と区別する', async () => {
    const zone = 'child.example.com';
    const ns = `ns1.${zone}`;
    const soaTimeout = { error: 'TIMEOUT', transport: 'tcp', retryFrom: 'udp-truncated' };
    const [log] = await traceDomain(zone, ['192.0.2.20'], new Map(), null, 2, [ns], {}, {
        queryDirectlyUDP: async (name, ip, cache, type) => type === 'NS'
            ? { rcode: 'NOERROR', flags: 1024, answers: [{ type: 'NS', name: zone, data: ns }] }
            : soaTimeout,
        queryDirectlyTCP: async () => ({ rcode: 'NOERROR' })
    }, {}, zone);
    assert.equal(log.status, 'LAME_DELEGATION_TIMEOUT');
    assert.equal(log.soaMatch.failure.detail, 'UDP 応答が切り詰められ、TCP に切り替えた SOA 問い合わせがタイムアウトしました。');
    assert.match(log.detail, /TCP に切り替えた SOA 問い合わせ/);
    assert.deepEqual(log.tcpCheck, { success: true });
});

test('委任先が TCP でも応答するかを、専用のキャッシュを使った SOA の問い合わせで確認する', async t => {
    const zone = 'child.example.com';
    const udp = async (name, ip, cache, type) => ({
        rcode: 'NOERROR', flags: 1024, answers: type === 'NS' ? [{ type, name: zone, data: `ns1.${zone}` }] : []
    });
    const cases = [
        ['TCP で応答', 2, async () => ({ rcode: 'NOERROR', flags: 1024, answers: [] }), { success: true }],
        ['TCP でタイムアウト', 2, async () => ({ error: 'TIMEOUT' }), { success: false, error: 'TIMEOUT' }],
        ['送信数の上限では判定しない', 2, async () => ({ error: 'QUERY_LIMIT_EXCEEDED' }), undefined],
        ['UDP だけを差し替えた場合は確認しない', 2, null, undefined],
        ['親サーバーでは確認しない', 1, async () => assert.fail('親サーバーには TCP で問い合わせない'), undefined]
    ];
    for (const [title, depth, tcp, expected] of cases) {
        await t.test(title, async () => {
            const cache = new Map();
            const tcpQueries = [];
            const [log] = await traceDomain(zone, ['192.0.2.20'], cache, null, depth, [], {}, {
                resolveServerIPs: async () => null,
                queryDirectlyUDP: udp,
                ...(tcp ? {
                    queryDirectlyTCP: async (name, ip, tcpCache, type) => {
                        tcpQueries.push([name, type, tcpCache === cache]);
                        return tcp();
                    }
                } : {})
            }, {}, zone);
            assert.deepEqual(log.tcpCheck, expected);
            if (expected) assert.deepEqual(tcpQueries, [[zone, 'SOA', false]]);
        });
    }
});

test('UDP で応答しない委任先や REFUSED を返す委任先も TCP での応答を確認し、宛先制限では判定しない', async t => {
    const zone = 'child.example.com';
    const cases = [
        ['UDP でタイムアウト', { error: 'TIMEOUT' }, async () => ({ error: 'TIMEOUT' }), { success: false, error: 'TIMEOUT' }],
        ['UDP でタイムアウトしても独立した TCP 確認は成功', { error: 'TIMEOUT', transport: 'udp' }, async () => ({ rcode: 'NOERROR' }), { success: true }],
        ['UDP で REFUSED', { rcode: 'REFUSED', flags: 0 }, async () => ({ rcode: 'REFUSED', flags: 0 }), { success: true }],
        ['宛先制限', { error: 'TIMEOUT' }, async () => assert.fail('拒否した宛先には送信しない'), undefined, () => false]
    ];
    for (const [title, udpResponse, tcp, expected, isAllowedServerIP] of cases) {
        await t.test(title, async () => {
            const [log] = await traceDomain(zone, ['192.0.2.20'], new Map(), null, 2, [], {}, {
                resolveServerIPs: async () => null,
                queryDirectlyUDP: async () => udpResponse,
                queryDirectlyTCP: tcp,
                ...(isAllowedServerIP ? { isAllowedServerIP } : {})
            }, {}, zone);
            assert.deepEqual(log.tcpCheck, expected);
            if (udpResponse.error === 'TIMEOUT' && !isAllowedServerIP) assert.equal(log.status, 'LAME_DELEGATION_TIMEOUT');
        });
    }
});

test('独立した TCP 応答確認だけの失敗は追跡のタイムアウトにならない', async () => {
    const zone = 'child.example.com';
    const ns = `ns1.${zone}`;
    const [log] = await traceDomain(zone, ['192.0.2.20'], new Map(), null, 2, [ns], {}, {
        queryDirectlyUDP: async (name, ip, cache, type) => ({
            rcode: 'NOERROR', flags: 1024,
            answers: type === 'NS'
                ? [{ type, name: zone, data: ns }]
                : [{ type: 'SOA', name: zone, data: {} }]
        }),
        queryDirectlyTCP: async () => ({ error: 'TIMEOUT' })
    }, {}, zone);
    assert.equal(log.status, 'SUCCESS');
    assert.deepEqual(log.tcpCheck, { success: false, error: 'TIMEOUT' });
});
