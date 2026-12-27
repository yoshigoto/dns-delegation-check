import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';

import { createApp } from '../dns-delegation-check.js';

const rootIP = '8.8.8.8';
const parentIP = '1.1.1.1';
const childIP = '9.9.9.9';
let traceClientId = 0;

function referral(zone, serverName, address) {
    return {
        flags: 0,
        answers: [],
        authorities: [{ type: 'NS', name: zone, data: serverName }],
        additionals: [{ type: 'A', name: serverName, data: address }]
    };
}

function authoritative(answers) {
    return { flags: 1024, answers, authorities: [], additionals: [] };
}

function createDnsFixture({
    mismatch = false, colocated = false, cname = false, childRrsets = null,
    timeoutChildIPs = [], nonAuthoritativeChildIPs = [], childOnlyServers = [],
    childSoaSerials = [], timeoutChildAaaa = false, recordAnswersByServer = {},
    blockedChildServerIP = '', childServerTargets = null, unresolvedChildNSNames = [],
    colocatedNsResponse, colocatedSoaResponse, colocatedDsResponse
} = {}) {
    const queries = [];
    const resolutions = [];
    const childServers = childServerTargets || (childRrsets
        ? [{ ip: childIP, name: 'ns1.example.com' }, { ip: blockedChildServerIP || '8.8.4.4', name: 'ns2.example.com' }]
        : [{ ip: childIP, name: 'ns.example.com' }]);
    const parentResponse = colocated
        ? colocatedNsResponse ?? authoritative([{ type: 'NS', name: 'example.com', data: 'ns.com' }])
        : {
            flags: 0,
            answers: [],
            authorities: childServers.map(server => ({ type: 'NS', name: 'example.com', data: server.name })),
            additionals: childServers
                .filter(server => !unresolvedChildNSNames.includes(server.name))
                .map(server => ({ type: 'A', name: server.name, data: server.ip }))
        };
    const childResponses = childServers.flatMap((server, index) => {
        const nsNames = childRrsets?.[index] || [mismatch ? 'other.example.com' : server.name];
        const nsResponse = timeoutChildIPs.includes(server.ip)
            ? { error: 'TIMEOUT', detail: 'no response' }
            : nonAuthoritativeChildIPs.includes(server.ip)
                ? { flags: 0, answers: [], authorities: [] }
                : authoritative(cname && index === 0
                    ? [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]
                    : nsNames.map(name => ({ type: 'NS', name: 'example.com', data: name })));
        return [
            [`${server.ip}|example.com|NS`, nsResponse],
            [`${server.ip}|example.com|SOA`, authoritative([
                {
                    type: 'SOA',
                    name: 'example.com',
                    ttl: 3600,
                    data: {
                        mname: 'ns1.example.com',
                        rname: 'hostmaster.example.com',
                        serial: childSoaSerials[index] ?? 2026120701,
                        refresh: 3600,
                        retry: 600,
                        expire: 1209600,
                        minimum: 300
                    }
                }
            ])],
            [`${server.ip}|${server.name}|A`, authoritative([
                { type: 'A', name: server.name, data: server.ip }
            ])],
            [`${server.ip}|${server.name}|AAAA`, timeoutChildAaaa ? { error: 'TIMEOUT' } : authoritative([])],
            [`${server.ip}|example.com|CNAME`, authoritative([])]
        ];
    });
    const childOnlyResponses = childOnlyServers.flatMap(server => [
        [`${server.ip}|example.com|NS`, authoritative(childRrsets[0].map(name => ({ type: 'NS', name: 'example.com', data: name })))],
        [`${server.ip}|example.com|SOA`, authoritative([{
            type: 'SOA', name: 'example.com', ttl: 3600,
            data: {
                mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: server.serial,
                refresh: 3600, retry: 600, expire: 1209600, minimum: 300
            }
        }])],
        [`${server.ip}|example.com|CNAME`, authoritative([])]
    ]);
    const responses = new Map([
        [`${rootIP}|com|NS`, referral('com', 'ns.com', parentIP)],
        [`${parentIP}|example.com|NS`, parentResponse],
        ...(colocated ? [
            [`${parentIP}|example.com|SOA`, colocatedSoaResponse ?? childResponses[1][1]],
            [`${parentIP}|example.com|CNAME`, authoritative([])],
            [`${parentIP}|example.com|DS`, colocatedDsResponse ?? authoritative([{ type: 'DS', name: 'example.com', data: {} }])]
        ] : []),
        ...childResponses,
        ...childServers.flatMap(server => ['A', 'AAAA'].map(type => [
            `${server.ip}|example.com|${type}`,
            authoritative(recordAnswersByServer[server.ip]?.[type] || [])
        ])),
        ...childOnlyResponses
    ]);

    return {
        queries,
        resolutions,
        dependencies: {
            resolveServerIPs: async (name, dependencies) => {
                resolutions.push({ name, dependencies });
                if (name === 'a.root-servers.net') return [rootIP];
                // 子の権威サーバーだけが返す NS 名の解決。登録のない名前は解決できないものとして扱う
                return childOnlyServers.filter(server => server.name === name).map(server => server.ip);
            },
            queryDirectlyUDP: async (name, serverIP, cache, type, options) => {
                queries.push({ name, serverIP, cache, type, options });
                const key = `${serverIP}|${name}|${type}`;
                assert.ok(responses.has(key), `Missing DNS fixture: ${key}`);
                return responses.get(key);
            }
        }
    };
}

async function withServer(t, dependencies, callback) {
    const server = createApp(dependencies).listen(0, '127.0.0.1');
    t.after(() => new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve());
        server.closeIdleConnections();
    }));
    await once(server, 'listening');
    await callback(`http://127.0.0.1:${server.address().port}`);
}

async function requestTrace(baseUrl, domain = 'example.com') {
    const response = await fetch(`${baseUrl}/api/trace`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': `192.0.2.${++traceClientId}`
        },
        body: JSON.stringify({ domain })
    });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /^application\/json\b/);
    const body = await response.json();
    assert.deepEqual(Object.keys(body).sort(), [
        'apexAssessment', 'childNsComparison', 'childSoaComparison', 'parentDelegationUnavailable', 'parentGlueInfos', 'parentNsComparison', 'success', 'traceLog', 'zoneApexLog'
    ]);
    assert.equal(body.success, true);
    assert.equal(typeof body.parentDelegationUnavailable, 'boolean');
    for (const key of ['parentGlueInfos', 'zoneApexLog', 'traceLog']) {
        assert.ok(Array.isArray(body[key]), key);
    }
    for (const log of [...body.zoneApexLog, ...body.traceLog]) {
        assert.equal(typeof log.server, 'string');
        assert.ok(log.parent === null || typeof log.parent === 'string');
        assert.equal(typeof log.status, 'string');
        assert.equal(typeof log.detail, 'string');
        for (const key of ['nsMatch', 'soaMatch']) {
            assert.ok(log[key] === undefined || log[key] === null || (
                typeof log[key]?.success === 'boolean' && log[key]?.msg === undefined
            ), key);
        }
        assert.ok(log.glueMatches === undefined || log.glueMatches === null || (
            Array.isArray(log.glueMatches) && log.glueMatches.length > 0 && log.glueMatches.every(glueMatch =>
                typeof glueMatch?.success === 'boolean' && glueMatch?.msg === undefined)
        ), 'glueMatches');
    }
    return body;
}

async function requestRecordCheck(baseUrl, domain = 'example.com', route = '/api/record-check') {
    const response = await fetch(`${baseUrl}${route}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': `192.0.2.${++traceClientId}`
        },
        body: JSON.stringify({ domain })
    });
    const body = await response.json();
    return { response, body };
}

test('GET /dns-record-check/ は専用ページとその inline script 用 CSP を返す', async t => {
    await withServer(t, {}, async baseUrl => {
        const response = await fetch(`${baseUrl}/dns-record-check/`);
        const html = await response.text();
        const csp = response.headers.get('content-security-policy') || '';

        assert.equal(response.status, 200);
        assert.match(html, /<title>DNSレコード変更チェッカー<\/title>/);
        assert.match(html, /id="expected-a"/);
        assert.ok((csp.match(/sha256-/g) || []).length >= 2);
    });
});

// 2 台の親サーバーが異なる委任を返す DNS の模擬応答。referrals は親サーバーごとの [NS 名, Glue] の一覧、
// childAddresses は子の権威サーバーが返す NS 名ごとの A レコード。
function createMultiParentDependencies({ referrals, childNsNames, childAddresses }) {
    const parents = [['1.1.1.1', 'a.ns.com'], ['1.0.0.1', 'b.ns.com']];
    const delegation = (zone, entries) => ({
        flags: 0, answers: [],
        authorities: entries.map(([data]) => ({ type: 'NS', name: zone, data })),
        additionals: entries.map(([name, data]) => ({ type: 'A', name, data }))
    });
    return {
        resolveServerIPs: async name => name === 'a.root-servers.net' ? [rootIP] : [],
        queryDirectlyUDP: async (name, serverIP, cache, type) => {
            if (serverIP === rootIP) return delegation('com', parents.map(([ip, nsName]) => [nsName, ip]));
            const parentIndex = parents.findIndex(([ip]) => ip === serverIP);
            if (parentIndex >= 0) return delegation('example.com', referrals[parentIndex]);
            if (type === 'NS') return authoritative(childNsNames.map(data => ({ type, name: 'example.com', data })));
            if (type === 'SOA') {
                return authoritative([{ type, name: 'example.com', ttl: 3600, data: {
                    mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
                } }]);
            }
            const address = type === 'A' ? childAddresses[name] : undefined;
            return authoritative(address ? [{ type, name, data: address }] : []);
        }
    };
}

test('POST /api/trace は委任の内容が異なる親サーバーごとに委任先を追跡し、問い合わせ済みの委任先はその親の委任と照合だけする', async t => {
    const dependencies = createMultiParentDependencies({
        // 2 台目の親サーバーだけが ns3 を委任する
        referrals: [
            [['ns1.example.com', '9.9.9.9'], ['ns2.example.com', '8.8.4.4']],
            [['ns1.example.com', '9.9.9.9'], ['ns2.example.com', '8.8.4.4'], ['ns3.example.com', '9.9.9.10']]
        ],
        childNsNames: ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'],
        childAddresses: { 'ns1.example.com': '9.9.9.9', 'ns2.example.com': '8.8.4.4', 'ns3.example.com': '9.9.9.10' }
    });
    await withServer(t, dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);

        assert.deepEqual(body.traceLog.map(log => [log.server, log.parent, log.nsMatch?.success ?? null, !!log.alreadyTracedUnder]), [
            ['1.1.1.1', null, null, false],
            ['9.9.9.9', '1.1.1.1', false, false],
            ['8.8.4.4', '1.1.1.1', false, false],
            ['1.0.0.1', null, null, false],
            ['9.9.9.10', '1.0.0.1', true, false],
            ['9.9.9.9', '1.0.0.1', true, true],
            ['8.8.4.4', '1.0.0.1', true, true]
        ]);
        assert.deepEqual(body.traceLog[5].alreadyTracedUnder, { server: '1.1.1.1', serverName: 'a.ns.com' });
        assert.equal(body.traceLog[5].soaMatch, null);
        assert.equal(body.childNsComparison.queriedServerCount, 3);
    });
});

test('POST /api/trace は問い合わせ済みの委任先も、ほかの親サーバーの NS 名ごとの Glue と照合する', async t => {
    const dependencies = createMultiParentDependencies({
        // 2 台目の親サーバーは ns2 にも同じアドレスの Glue を返すが、子の権威データでは ns2 のアドレスが異なる
        referrals: [
            [['ns1.example.com', '9.9.9.9']],
            [['ns1.example.com', '9.9.9.9'], ['ns2.example.com', '9.9.9.9']]
        ],
        childNsNames: ['ns1.example.com', 'ns2.example.com'],
        childAddresses: { 'ns1.example.com': '9.9.9.9', 'ns2.example.com': '9.9.9.99' }
    });
    const queries = [];
    const query = dependencies.queryDirectlyUDP;
    dependencies.queryDirectlyUDP = (name, serverIP, cache, type, options) => {
        queries.push(`${serverIP}|${name}|${type}`);
        return query(name, serverIP, cache, type, options);
    };
    await withServer(t, dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const comparison = body.traceLog.find(log => log.alreadyTracedUnder);

        assert.deepEqual([comparison.server, comparison.parent, comparison.status], ['9.9.9.9', '1.0.0.1', 'LAME_DELEGATION_NOT_MATCH']);
        assert.deepEqual(comparison.glueMatches.map(({ nsName, status }) => [nsName, status]), [
            ['ns1.example.com', 'MATCH'],
            ['ns2.example.com', 'MISMATCH']
        ]);
        // 照合では取得済みの応答を使い、NS (ゾーン頂点探索と委任追跡の 1 回ずつ) と ns1 の A を再送しない
        const count = key => queries.filter(entry => entry === key).length;
        assert.deepEqual([
            count('9.9.9.9|example.com|NS'), count('9.9.9.9|ns1.example.com|A'), count('9.9.9.9|ns2.example.com|A')
        ], [2, 1, 1]);
    });
});

test('POST /api/trace は正常な委任を HTTP 200 と所定の JSON で返す', async t => {
    const fixture = createDnsFixture();
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl, ' HTTPS://Example.COM/ ');

        assert.equal(body.parentDelegationUnavailable, false);
        assert.deepEqual(body.zoneApexLog.map(log => log.status), [
            'FOLLOW_DELEGATION', 'FOLLOW_DELEGATION', 'ZONE_CANDIDATE_FOUND'
        ]);
        assert.deepEqual(body.zoneApexLog.map(log => log.qname), ['com', 'example.com', 'example.com']);
        assert.deepEqual(body.traceLog.map(log => log.status), ['DELEGATED', 'SUCCESS']);
        assert.equal(body.traceLog[0].delegatedZone, 'example.com');
        assert.deepEqual(body.traceLog[0].adoptedGlueNsNames, ['ns.example.com']);
        const child = body.traceLog[1];
        assert.equal(child.server, childIP);
        assert.equal(child.serverName, 'ns.example.com');
        assert.equal(child.parent, parentIP);
        assert.equal(child.nsMatch.success, true);
        assert.equal(child.glueMatches[0].success, true);
        assert.equal(child.soaMatch.success, true);
        assert.equal(child.soaMatch.owner, 'example.com');
        assert.equal(child.soaMatch.ownerMatch, true);
        assert.equal(child.soaMatch.record.owner, 'example.com');
        assert.equal(child.soaMatch.record.ttl, 3600);
        assert.deepEqual(child.nsMatch.parentNs, ['ns.example.com']);
        assert.deepEqual(child.nsMatch.childNs, ['ns.example.com']);
        assert.equal(child.glueMatches[0].nsName, 'ns.example.com');
        assert.deepEqual(child.glueMatches[0].childIps, child.glueMatches[0].parentIps);
        assert.equal(child.soaMatch.zone, 'example.com');
        assert.equal(child.soaMatch.record.serial, 2026120701);
        assert.equal(child.soaMatch.comparisonStatus, 'SINGLE_SERVER');
        assert.equal(child.soaMatch.totalCount, 1);
        assert.equal(child.soaMatch.failure, undefined);
        assert.deepEqual(body.parentGlueInfos, [{
            server: parentIP,
            serverName: 'ns.com',
            parentZone: 'com',
            delegatedZone: 'example.com',
            nsRrset: ['ns.example.com'],
            records: [{
                type: 'A', name: 'ns.example.com', data: childIP, classification: 'in-domain'
            }]
        }]);
        assert.deepEqual(body.parentNsComparison, {
            status: 'SINGLE_SERVER',
            queriedServerCount: 1,
            respondingServerCount: 1,
            groups: [{
                nsNames: ['ns.example.com'],
                servers: [{ server: parentIP, serverName: 'ns.com' }]
            }],
            missingServers: [],
            unavailableServers: []
        });

        assert.deepEqual(body.childNsComparison, {
            status: 'SINGLE_SERVER',
            queriedServerCount: 1,
            respondingServerCount: 1,
            groups: [{
                nsNames: ['ns.example.com'],
                servers: [{ server: childIP, serverName: 'ns.example.com' }]
            }],
            missingServers: [],
            unavailableServers: [],
            differingNsNames: [],
            childOnlyNs: [],
            invalidNsNames: []
        });
        assert.deepEqual(body.childSoaComparison.status, 'SINGLE_SERVER');

        assert.equal(fixture.resolutions.length, 1);
        const { dependencies } = fixture.resolutions[0];
        assert.ok(dependencies.dnsResponseCache instanceof Map);
        assert.ok(dependencies.signal instanceof AbortSignal);
        assert.ok(fixture.queries.length > 0);
        assert.ok(fixture.queries.every(query =>
            query.cache === dependencies.dnsResponseCache &&
            query.options.signal === dependencies.signal &&
            !query.options.signal.aborted
        ));
        assert.deepEqual(fixture.queries.map(({ name, serverIP, type }) => [name, serverIP, type]), [
            ['com', rootIP, 'NS'],
            ['example.com', parentIP, 'NS'],
            ['example.com', childIP, 'NS'],
            ['example.com', parentIP, 'NS'],
            ['example.com', childIP, 'NS'],
            ['example.com', childIP, 'SOA'],
            ['ns.example.com', childIP, 'A'],
            ['ns.example.com', childIP, 'AAAA'],
            ['example.com', childIP, 'CNAME']
        ]);

        const repeated = await requestTrace(baseUrl);
        assert.deepEqual(repeated, body);
        assert.equal(fixture.resolutions.length, 2);
        const nextDependencies = fixture.resolutions[1].dependencies;
        assert.notEqual(nextDependencies.dnsResponseCache, dependencies.dnsResponseCache);
        assert.notEqual(nextDependencies.signal, dependencies.signal);
    });
});

test('POST /api/record-check は入力名のレコードを各権威サーバーから取得する', async t => {
    const fixture = createDnsFixture({
        recordAnswersByServer: {
            [childIP]: {
                A: [{ type: 'A', name: 'example.com', data: '203.0.113.10', ttl: 300 }]
            }
        }
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { response, body } = await requestRecordCheck(baseUrl, 'example.com', '/dns-record-check/api/record-check');

        assert.equal(response.status, 200);
        assert.equal(body.success, true);
        assert.deepEqual(Object.keys(body).sort(), ['recordCheck', 'success']);
        assert.equal(body.recordCheck.name, 'example.com');
        assert.equal(body.recordCheck.zoneApex, 'example.com');
        assert.equal(body.recordCheck.parentDelegationUnavailable, false);
        assert.equal(body.recordCheck.parentNsComparison.status, 'SINGLE_SERVER');
        assert.deepEqual(body.recordCheck.parentNsComparison.groups[0].nsNames, ['ns.example.com']);
        assert.deepEqual(body.recordCheck.parentChildNsComparison, {
            checkedServerCount: 1,
            matchingServerCount: 1,
            mismatchingServerCount: 0,
            groups: [{
                parentNs: ['ns.example.com'],
                childNs: ['ns.example.com'],
                combinedParentDelegations: false,
                parentServers: [{ server: parentIP, serverName: 'ns.com' }],
                childServers: [{ server: childIP, serverName: 'ns.example.com' }]
            }],
            unconfirmedServers: []
        });
        assert.deepEqual(body.recordCheck.queryTypes, ['A', 'AAAA', 'NS', 'SOA', 'CNAME']);
        assert.deepEqual(body.recordCheck.servers.map(server => server.server), [childIP]);
        assert.deepEqual(body.recordCheck.servers[0].records.find(record => record.type === 'A').answers, [
            { type: 'A', name: 'example.com', data: '203.0.113.10', ttl: 300 }
        ]);
        assert.ok(fixture.queries.some(query =>
            query.serverIP === childIP && query.name === 'example.com' && query.type === 'A'
        ));
        const apiResponse = await requestRecordCheck(baseUrl);
        assert.deepEqual(apiResponse.body.recordCheck, body.recordCheck);
    });
});

test('POST /api/record-check は親の委任 NS と子の権威 NS の不一致を返す', async t => {
    const fixture = createDnsFixture({ mismatch: true });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { response, body } = await requestRecordCheck(baseUrl);

        assert.equal(response.status, 200);
        assert.deepEqual(body.recordCheck.parentChildNsComparison, {
            checkedServerCount: 1,
            matchingServerCount: 0,
            mismatchingServerCount: 1,
            groups: [{
                parentNs: ['ns.example.com'],
                childNs: ['other.example.com'],
                combinedParentDelegations: false,
                parentServers: [{ server: parentIP, serverName: 'ns.com' }],
                childServers: [{ server: childIP, serverName: 'ns.example.com' }]
            }],
            unconfirmedServers: [{ server: 'other.example.com', serverName: '' }]
        });
    });
});

test('親サーバーごとの委任と比較結果を対応付け、未確認の子を分けて返す', async t => {
    const dependencies = createMultiParentDependencies({
        referrals: [
            [['ns1.example.com', '9.9.9.9'], ['ns2.example.com', '8.8.4.4']],
            [['ns1.example.com', '9.9.9.9'], ['ns3.example.com', '9.9.9.10']]
        ],
        childNsNames: ['ns1.example.com', 'ns3.example.com'],
        childAddresses: { 'ns1.example.com': '9.9.9.9', 'ns2.example.com': '8.8.4.4', 'ns3.example.com': '9.9.9.10' }
    });
    const query = dependencies.queryDirectlyUDP;
    dependencies.queryDirectlyUDP = (name, serverIP, cache, type, options) =>
        serverIP === '8.8.4.4' ? { error: 'TIMEOUT', detail: 'no response' }
            : query(name, serverIP, cache, type, options);
    await withServer(t, dependencies, async baseUrl => {
        const { body } = await requestRecordCheck(baseUrl);
        const comparison = body.recordCheck.parentChildNsComparison;
        assert.deepEqual([comparison.checkedServerCount, comparison.matchingServerCount, comparison.mismatchingServerCount], [2, 1, 1]);
        assert.deepEqual(comparison.groups, [{
            parentNs: ['ns1.example.com', 'ns2.example.com'],
            childNs: ['ns1.example.com', 'ns3.example.com'],
            combinedParentDelegations: false,
            parentServers: [{ server: '1.1.1.1', serverName: 'a.ns.com' }],
            childServers: [{ server: '9.9.9.9', serverName: 'ns1.example.com' }]
        }, {
            parentNs: ['ns1.example.com', 'ns3.example.com'],
            childNs: ['ns1.example.com', 'ns3.example.com'],
            combinedParentDelegations: false,
            parentServers: [{ server: '1.0.0.1', serverName: 'b.ns.com' }],
            childServers: [
                { server: '9.9.9.10', serverName: 'ns3.example.com' },
                { server: '9.9.9.9', serverName: 'ns1.example.com' }
            ]
        }]);
        assert.deepEqual(comparison.unconfirmedServers, [{ server: '8.8.4.4', serverName: 'ns2.example.com' }]);
    });
});

test('入力名がゾーン頂点でなくても親子比較には頂点の NS 応答を使う', async t => {
    const fixture = createDnsFixture({ mismatch: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[0] !== 'www.example.com') return query(...args);
        return authoritative(args[3] === 'NS'
            ? [{ type: 'CNAME', name: 'www.example.com', data: 'alias.example.net' }]
            : []);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { body } = await requestRecordCheck(baseUrl, 'www.example.com');
        assert.equal(body.recordCheck.zoneApex, 'example.com');
        assert.deepEqual(body.recordCheck.parentChildNsComparison.groups[0].childNs, ['other.example.com']);
        assert.equal(body.recordCheck.servers[0].records.find(record => record.type === 'NS').answers[0].type, 'CNAME');
    });
});

test('子だけの NS に対しては親の委任を合わせた比較だと識別できる', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'];
    const fixture = createDnsFixture({
        childRrsets: [rrset, rrset],
        childOnlyServers: [{ ip: '4.4.4.4', name: 'ns3.example.com', serial: 1 }]
    });
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) =>
        args[0] === 'example.com' && args[1] === '4.4.4.4' && ['A', 'AAAA'].includes(args[3])
            ? authoritative([]) : query(...args);
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { body } = await requestRecordCheck(baseUrl);
        const group = body.recordCheck.parentChildNsComparison.groups.find(group => group.combinedParentDelegations);
        assert.deepEqual(group.parentNs, ['ns1.example.com', 'ns2.example.com']);
        assert.deepEqual(group.childNs, rrset);
        assert.deepEqual(group.parentServers, []);
        assert.deepEqual(group.childServers, [{ server: '4.4.4.4', serverName: 'ns3.example.com' }]);
    });
});

test('POST /api/record-check は到達可能な権威サーバーが一部でも未確認先を網羅性に含める', async t => {
    const fixture = createDnsFixture({
        childRrsets: [['ns1.example.com'], ['ns2.example.com']],
        blockedChildServerIP: '127.0.0.1'
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { response, body } = await requestRecordCheck(baseUrl);
        const recordCheck = body.recordCheck;

        assert.equal(response.status, 200);
        assert.deepEqual(recordCheck.servers.map(server => server.server), [childIP]);
        assert.deepEqual(recordCheck.unavailableServers, [{
            server: '127.0.0.1',
            serverName: 'ns2.example.com',
            reason: 'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
            detail: '委任先 NS の IP アドレス (127.0.0.1) はグローバルユニキャストアドレスではないため、問い合わせを行いません。'
        }]);
        assert.equal(recordCheck.incomplete, true);
        assert.ok(fixture.queries.every(query => query.serverIP !== '127.0.0.1'));
    });
});

test('POST /api/record-check は上限超過で追跡できない委任先を未確認として数える', async t => {
    const nsNames = Array.from({ length: 33 }, (_, index) => `ns${index + 1}.example.com`);
    const childServerTargets = nsNames.map((name, index) => ({ name, ip: `9.9.9.${index + 1}` }));
    const fixture = createDnsFixture({
        childServerTargets,
        childRrsets: nsNames.map(() => nsNames)
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { response, body } = await requestRecordCheck(baseUrl);
        const recordCheck = body.recordCheck;
        const skipped = childServerTargets.at(-1);

        assert.equal(response.status, 200);
        assert.equal(recordCheck.queriedServerCount, 32);
        assert.deepEqual(recordCheck.unavailableServers.map(({ server, serverName, reason }) =>
            [server, serverName, reason]), [[skipped.ip, skipped.name, 'ADDRESS_LIMIT_EXCEEDED']]);
        assert.equal(recordCheck.incomplete, true);
        assert.ok(fixture.queries.every(query => query.serverIP !== skipped.ip));
    });
});

test('POST /api/record-check は IP アドレスを解決できない委任先を未確認として数える', async t => {
    const fixture = createDnsFixture({
        childRrsets: [['ns1.example.com', 'ns2.example.com'], ['ns1.example.com', 'ns2.example.com']],
        unresolvedChildNSNames: ['ns2.example.com']
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const { response, body } = await requestRecordCheck(baseUrl);
        const recordCheck = body.recordCheck;

        assert.equal(response.status, 200);
        assert.deepEqual(recordCheck.servers.map(server => server.server), [childIP]);
        assert.deepEqual(recordCheck.unavailableServers.map(({ server, serverName, reason }) =>
            [server, serverName, reason]), [[
            'ns2.example.com', 'ns2.example.com', 'LAME_DELEGATION_NO_NS_IP_ADDRESS'
        ]]);
        assert.equal(recordCheck.incomplete, true);
    });
});

test('POST /api/trace はアンダースコアを含むゾーンへの委任を探索して追跡する', async t => {
    const apex = '_acme-challenge.example.com';
    const nsName = `ns.${apex}`;
    const apexIP = '4.2.2.2';
    const queries = [];
    const responses = new Map([
        [`${rootIP}|com|NS`, referral('com', 'ns.com', parentIP)],
        [`${parentIP}|example.com|NS`, referral('example.com', 'ns.example.com', childIP)],
        [`${childIP}|${apex}|NS`, referral(apex, nsName, apexIP)],
        [`${apexIP}|${apex}|NS`, authoritative([{ type: 'NS', name: apex, data: nsName }])],
        [`${apexIP}|${apex}|SOA`, authoritative([{ type: 'SOA', name: apex, ttl: 300, data: {
            mname: nsName, rname: 'hostmaster.example.com', serial: 1,
            refresh: 3600, retry: 600, expire: 1209600, minimum: 300
        } }])],
        [`${apexIP}|${apex}|CNAME`, authoritative([])],
        [`${apexIP}|${nsName}|A`, authoritative([{ type: 'A', name: nsName, data: apexIP }])],
        [`${apexIP}|${nsName}|AAAA`, authoritative([])]
    ]);
    const query = async (name, serverIP, cache, type) => {
        const key = `${serverIP}|${name}|${type}`;
        queries.push(key);
        assert.ok(responses.has(key), `Missing DNS fixture: ${key}`);
        return responses.get(key);
    };
    await withServer(t, {
        resolveServerIPs: async name => name === 'a.root-servers.net' ? [rootIP] : [],
        queryDirectlyUDP: query,
        queryDirectlyTCP: query
    }, async baseUrl => {
        const body = await requestTrace(baseUrl, '_ACME-Challenge.Example.COM.');

        assert.equal(body.zoneApexLog.at(-1).status, 'ZONE_CANDIDATE_FOUND');
        assert.equal(body.zoneApexLog.at(-1).qname, apex);
        assert.deepEqual(body.traceLog.map(log => log.status), ['DELEGATED', 'SUCCESS']);
        assert.equal(body.traceLog[0].delegatedZone, apex);
        assert.equal(body.traceLog[1].soaMatch.owner, apex);
        assert.ok(queries.includes(`${childIP}|${apex}|NS`));
        assert.ok(queries.includes(`${apexIP}|${apex}|SOA`));
    });
});

test('POST /api/trace は NS 不一致を HTTP エラーではなく検査結果として返す', async t => {
    const fixture = createDnsFixture({ mismatch: true });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.parentDelegationUnavailable, false);
        assert.deepEqual(body.traceLog.map(log => log.status), [
            'DELEGATED', 'LAME_DELEGATION_NOT_MATCH', 'LAME_DELEGATION_NO_NS_IP_ADDRESS'
        ]);
        assert.equal(body.traceLog[1].nsMatch.success, false);
        assert.equal(body.traceLog[1].glueMatches[0].success, true);
    });
});

test('POST /api/trace は Glue の比較が不完全でも確認済みの SOA 不一致を報告する', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com'];
    const fixture = createDnsFixture({
        childRrsets: [rrset, rrset],
        childSoaSerials: [2026120701, 2026120702],
        timeoutChildAaaa: true
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const childLogs = body.traceLog.filter(log => log.glueMatches);
        assert.equal(childLogs.length, 2);
        assert.equal(body.childSoaComparison.status, 'MISMATCH');
        for (const log of childLogs) {
            assert.equal(log.status, 'LAME_DELEGATION_SOA_MISMATCH');
            assert.equal(log.glueMatches[0].status, 'INCOMPLETE');
            assert.equal(log.glueMatches[0].records.find(record => record.type === 'AAAA').error, 'TIMEOUT');
        }
    });
});

test('POST /api/trace は応答した子権威サーバー間の NS RRset 差分を集計する', async t => {
    const fixture = createDnsFixture({
        childRrsets: [
            ['ns1.example.com', 'ns2.example.com'],
            ['ns1.example.com', 'ns3.example.com']
        ]
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        // ns3 は子のみの NS で IP アドレスを取得できず、比較できないサーバーが残る
        assert.equal(body.childNsComparison.status, 'MISMATCH_INCOMPLETE');
        assert.deepEqual(body.childNsComparison.differingNsNames, ['ns2.example.com', 'ns3.example.com']);
        const childLogs = body.traceLog.filter(log => log.childNsInfo);
        assert.equal(childLogs.length, 2);
        assert.deepEqual(childLogs[0].childNsInfo.differingNsNames, ['ns2.example.com', 'ns3.example.com']);
        assert.deepEqual(childLogs[1].childNsInfo.nsRrset, ['ns1.example.com', 'ns3.example.com']);
        assert.deepEqual(body.childNsComparison.childOnlyNs, [{ nsName: 'ns3.example.com', ips: [], status: 'FAILED' }]);
        const unresolved = body.traceLog.find(log => log.server === 'ns3.example.com');
        assert.equal(unresolved.status, 'LAME_DELEGATION_NO_NS_IP_ADDRESS');
        assert.equal(unresolved.childOnly, true);
    });
});

test('POST /api/trace は IP アドレスを取得できない子のみの NS を、比較不能なサーバーとして扱う', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'];
    const fixture = createDnsFixture({ childRrsets: [rrset, rrset] });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.status, 'INCOMPLETE');
        assert.deepEqual(body.childNsComparison.unavailableServers.map(({ server, childOnly }) => [server, childOnly]),
            [['ns3.example.com', true]]);
        assert.equal(body.childSoaComparison.status, 'INCOMPLETE');
        assert.equal(body.childSoaComparison.unavailableServers[0].server, 'ns3.example.com');
    });
});

test('POST /api/trace は子の権威サーバーだけが返す NS 名のサーバーも NS・SOA の比較に含める', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'];
    const fixture = createDnsFixture({
        childRrsets: [rrset, rrset],
        childOnlyServers: [{ ip: '4.4.4.4', name: 'ns3.example.com', serial: 2026120702 }]
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.status, 'MATCH');
        assert.equal(body.childNsComparison.queriedServerCount, 3);
        assert.deepEqual(body.childNsComparison.groups[0].servers.map(server => server.childOnly), [undefined, undefined, true]);
        assert.deepEqual(body.childNsComparison.childOnlyNs, [{ nsName: 'ns3.example.com', ips: ['4.4.4.4'], status: 'RESOLVED' }]);
        assert.equal(body.childSoaComparison.status, 'MISMATCH');
        assert.equal(body.childSoaComparison.groups.length, 2);
        assert.deepEqual(body.childSoaComparison.groups.map(group => group.complete), [true, true]);
        assert.deepEqual(body.childSoaComparison.groups[1].servers, [
            { server: '4.4.4.4', serverName: 'ns3.example.com', childOnly: true }
        ]);
        // 子だけが持つサーバーの NS 比較が親の委任と一致しないことは、親子 NS の照合として示す
        const childOnlyLog = body.traceLog.find(log => log.server === '4.4.4.4');
        assert.equal(childOnlyLog.childOnly, true);
        assert.equal(childOnlyLog.nsMatch.success, false);
        assert.equal(body.traceLog.find(log => log.server === childIP).soaMatch.comparisonStatus, 'MISMATCH');
    });
});

test('POST /api/trace は上限を超えた子のみの NS アドレスを問い合わせず、比較を不完全として返す', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'];
    const childOnlyServers = Array.from({ length: 33 }, (_, index) =>
        ({ ip: `5.5.5.${index + 1}`, name: 'ns3.example.com', serial: 2026120701 }));
    const fixture = createDnsFixture({ childRrsets: [rrset, rrset], childOnlyServers });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const skipped = body.traceLog.filter(log => log.status === 'ADDRESS_LIMIT_EXCEEDED');
        assert.equal(skipped.length, 1);
        const skippedIP = skipped[0].server;
        assert.equal(body.childNsComparison.status, 'INCOMPLETE');
        assert.deepEqual(body.childNsComparison.unavailableServers.map(server => server.server), [skippedIP]);
        assert.equal(body.childSoaComparison.status, 'INCOMPLETE');
        assert.ok(fixture.queries.every(query => query.serverIP !== skippedIP));
    });
});

test('POST /api/trace は IP アドレス形式の子の NS 名を RFC 違反として返し、問い合わせない', async t => {
    const rrset = ['192.0.2.50', 'ns1.example.com', 'ns2.example.com'];
    const fixture = createDnsFixture({ childRrsets: [rrset, rrset] });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.deepEqual(body.childNsComparison.invalidNsNames, ['192.0.2.50']);
        assert.deepEqual(body.childNsComparison.childOnlyNs, []);
        assert.equal(body.childNsComparison.queriedServerCount, 2);
        const invalid = body.traceLog.find(log => log.server === '192.0.2.50');
        assert.equal(invalid.status, 'LAME_DELEGATION_INVALID_NS_NAME');
        assert.equal(invalid.childOnly, true);
        assert.equal(invalid.parent, null);
        assert.deepEqual(fixture.resolutions.map(({ name }) => name), ['a.root-servers.net']);
        assert.ok(fixture.queries.every(query => query.name !== '192.0.2.50' && query.serverIP !== '192.0.2.50'));
    });
});

test('POST /api/trace は応答した子権威サーバー間の一致も集計する', async t => {
    const rrset = ['ns1.example.com', 'ns2.example.com'];
    const fixture = createDnsFixture({ childRrsets: [rrset, rrset] });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.status, 'MATCH');
        assert.equal(body.childNsComparison.respondingServerCount, 2);
        assert.deepEqual(body.childNsComparison.groups, [{
            nsNames: rrset,
            servers: [
                { server: childIP, serverName: 'ns1.example.com' },
                { server: '8.8.4.4', serverName: 'ns2.example.com' }
            ]
        }]);
        assert.deepEqual(body.childNsComparison.differingNsNames, []);
    });
});

test('POST /api/trace は権威 SOA があっても NS の空の権威応答を別に報告する', async t => {
    const fixture = createDnsFixture({
        childRrsets: [[], ['ns1.example.com', 'ns2.example.com']]
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const log = body.traceLog.find(entry => entry.server === childIP);
        assert.equal(log.status, 'LAME_DELEGATION_NO_APEX_NS');
        assert.match(log.detail, /権威応答 \(AA=1\) がありましたが、Answer セクションは空でした/);
        assert.equal(log.soaMatch.success, true);
        assert.deepEqual(body.childNsComparison.missingServers, [{
            server: childIP, serverName: 'ns1.example.com'
        }]);
    });
});

test('POST /api/trace は非権威 NOERROR 応答を NS 欠落ではなく比較不能として集計する', async t => {
    const rrset = ['ns1.example.com'];
    const fixture = createDnsFixture({
        childRrsets: [rrset, rrset],
        nonAuthoritativeChildIPs: [childIP]
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.status, 'INCOMPLETE');
        assert.equal(body.childNsComparison.respondingServerCount, 1);
        assert.deepEqual(body.childNsComparison.missingServers, []);
        assert.deepEqual(body.childNsComparison.unavailableServers.map(server => server.server), [childIP]);
        const nonAuthoritative = body.traceLog.find(log => log.server === childIP);
        assert.equal(nonAuthoritative.childNsInfo, undefined);
    });
});

test('POST /api/trace はタイムアウトした子権威サーバーを比較対象から除外して応答数を示す', async t => {
    const fixture = createDnsFixture({
        childRrsets: [
            ['ns1.example.com', 'ns2.example.com'],
            ['ns1.example.com', 'ns2.example.com']
        ],
        timeoutChildIPs: ['8.8.4.4']
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.status, 'INCOMPLETE');
        assert.equal(body.childNsComparison.queriedServerCount, 2);
        assert.equal(body.childNsComparison.respondingServerCount, 1);
        assert.deepEqual(body.childNsComparison.unavailableServers, [{
            server: '8.8.4.4', serverName: 'ns2.example.com',
            error: 'LAME_DELEGATION_TIMEOUT', detail: 'NS 問い合わせがタイムアウトしました。'
        }]);
        assert.deepEqual(body.childNsComparison.differingNsNames, []);
    });
});

test('POST /api/trace は親子同居でも到達済みサーバーの子ゾーン NS と SOA を確認する', async t => {
    const fixture = createDnsFixture({ colocated: true });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.parentDelegationUnavailable, true);
        assert.deepEqual(body.parentGlueInfos, []);
        assert.deepEqual(body.traceLog.map(log => log.status), ['COLOCATED_DELEGATION', 'COLOCATED_ZONE_CHECK']);
        assert.equal(body.zoneApexLog.at(-1).status, 'ZONE_CANDIDATE_FOUND');
        assert.equal(body.parentNsComparison, null);
        assert.equal(body.childNsComparison.reachedServersOnly, true);
        assert.deepEqual(body.childNsComparison.missingServers, []);
        assert.equal(body.childNsComparison.groups[0].nsNames[0], 'ns.com');
        assert.equal(body.childSoaComparison.groups[0].record.owner, 'example.com');
        assert.ok(fixture.queries.some(query => query.serverIP === parentIP && query.type === 'SOA'));
    });
});

test('親子同居でも IP アドレス形式の NS を警告し、新たな NS の名前解決や問い合わせをしない', async t => {
    const fixture = createDnsFixture({
        colocated: true,
        colocatedNsResponse: authoritative([
            { type: 'NS', name: 'example.com', data: '192.0.2.50' },
            { type: 'NS', name: 'example.com', data: 'unreached.example.net' }
        ])
    });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.deepEqual(body.childNsComparison.invalidNsNames, ['192.0.2.50']);
        assert.deepEqual(body.childNsComparison.childOnlyNs, []);
        const invalid = body.traceLog.find(log => log.status === 'LAME_DELEGATION_INVALID_NS_NAME');
        assert.equal(invalid.server, '192.0.2.50');
        assert.equal(invalid.childOnly, false);
        assert.deepEqual(fixture.resolutions.map(({ name }) => name), ['a.root-servers.net']);
        assert.ok(fixture.queries.every(query => [rootIP, parentIP].includes(query.serverIP)));
        assert.ok(fixture.queries.every(query => !['192.0.2.50', 'unreached.example.net'].includes(query.name)));
    });
});

test('親子同居では同一サーバーの子ゾーン権威応答を根拠に NS・SOA の欠落を区別する', async t => {
    const parentSoa = { type: 'SOA', name: 'com', data: {} };
    for (const [label, options, missingNs, missingSoa] of [
        ['NS 欠落', { colocatedNsResponse: authoritative([]) }, true, false],
        ['SOA 欠落', { colocatedSoaResponse: authoritative([]) }, false, true],
        ['親ゾーンの否定応答', {
            colocatedNsResponse: { ...authoritative([]), authorities: [parentSoa] },
            colocatedSoaResponse: { ...authoritative([]), authorities: [parentSoa] }
        }, false, false],
        ['親ゾーンの NS 否定応答と子の SOA', {
            colocatedNsResponse: { ...authoritative([]), authorities: [parentSoa] }
        }, false, false],
        ['NS の CNAME 応答', {
            colocatedNsResponse: authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }])
        }, false, false],
        ['非権威 SOA 応答', {
            colocatedSoaResponse: { flags: 0, answers: [], authorities: [] }
        }, false, false],
        ['親ゾーンの SOA 否定応答', {
            colocatedSoaResponse: { ...authoritative([]), authorities: [parentSoa] }
        }, false, false],
        ['SOA タイムアウト', {
            colocatedNsResponse: authoritative([]), colocatedSoaResponse: { error: 'TIMEOUT' }
        }, false, false],
        ['SOA の CNAME 応答', {
            colocatedSoaResponse: authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }])
        }, false, false]
    ]) {
        await t.test(label, async t => {
            const fixture = createDnsFixture({ colocated: true, ...options });
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.equal(body.parentDelegationUnavailable, true);
                assert.equal(body.parentNsComparison, null);
                assert.equal(body.childNsComparison.missingServers.length > 0, missingNs);
                const log = body.traceLog.find(entry => entry.server === parentIP);
                assert.equal(log.soaMatch.authoritative === true && log.soaMatch.soaPresent === false, missingSoa);
                if (!missingNs && options.colocatedNsResponse) {
                    assert.equal(body.childNsComparison.status, 'INCOMPLETE');
                    assert.equal(body.childNsComparison.unavailableServers[0].server, parentIP);
                }
                if (label === 'SOA タイムアウト') assert.match(log.detail, /SOA: TIMEOUT/);
            });
        });
    }
});

test('親子同居の NS 検査が不完全でも SOA を確認し、NS 欠落とはしない', async t => {
    for (const [label, response, detail] of [
        ['タイムアウト', { error: 'TIMEOUT' }, /NS: TIMEOUT/],
        ['非権威応答', { flags: 0, answers: [], authorities: [] }, /NS: NOERROR \(AA=0\)/]
    ]) {
        await t.test(label, async t => {
            const fixture = createDnsFixture({ colocated: true });
            const query = fixture.dependencies.queryDirectlyUDP;
            let nsQueries = 0;
            fixture.dependencies.queryDirectlyUDP = async (...args) => {
                if (args[0] === 'example.com' && args[1] === parentIP && args[3] === 'NS' && ++nsQueries === 2) {
                    return response;
                }
                return query(...args);
            };
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.deepEqual(body.childNsComparison.missingServers, []);
                assert.equal(body.childNsComparison.status, 'INCOMPLETE');
                assert.equal(body.childSoaComparison.groups[0].record.owner, 'example.com');
                assert.match(body.traceLog.find(log => log.server === parentIP).detail, detail);
            });
        });
    }
});

test('親子同居の探索で観測した権威 CNAME は後続照会が失敗しても保持する', async t => {
    const fixture = createDnsFixture({ colocated: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    const secondIP = '8.8.4.4';
    let firstServerNsQueries = 0;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const [name, serverIP, , type] = args;
        if (name === 'com' && serverIP === rootIP && type === 'NS') {
            const response = referral('com', 'ns.com', parentIP);
            response.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
            response.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
            return response;
        }
        if (name === 'example.com' && serverIP === parentIP) {
            if (type === 'NS' && ++firstServerNsQueries === 1) {
                return authoritative([{ type: 'CNAME', name, data: 'alias.example.net' }]);
            }
            return { error: 'TIMEOUT' };
        }
        return query(name, serverIP === secondIP ? parentIP : serverIP, ...args.slice(2));
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const observed = body.zoneApexLog.find(log => log.status === 'CNAME_OBSERVED' && log.serverIp === parentIP);
        const candidate = body.zoneApexLog.find(log => log.status === 'ZONE_CANDIDATE_FOUND');
        assert.equal(body.parentDelegationUnavailable, true);
        assert.equal(observed.parentLogId, null);
        assert.notEqual(candidate.parentLogId, observed.parentLogId);
        assert.equal(body.apexAssessment.servers.find(server => server.server === parentIP).status, 'CNAME');
        assert.equal(body.apexAssessment.servers.find(server => server.server === parentIP).cnameTarget, 'alias.example.net');
        assert.equal(body.apexAssessment.servers.find(server => server.server === secondIP).status, 'CONFIRMED');
        assert.ok(body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND' && log.serverIp === parentIP));
        assert.ok(body.zoneApexLog.some(log => log.status === 'NETWORK_ERROR' && log.detail.includes(`(${parentIP}, qname: example.com, qtype: CNAME)`)));
    });
});

test('親子同居の探索中の SOA 応答で観測した CNAME を後続照会の失敗後も保持する', async t => {
    for (const [label, response, expectedStatus] of [
        ['NOERROR', authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]), 'CNAME'],
        ['NXDOMAIN', { ...authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]), rcode: 'NXDOMAIN' }, 'CNAME'],
        ['非権威応答', { flags: 0, answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }] }, 'UNCONFIRMED'],
        ['DNAME 合成', authoritative([
            { type: 'DNAME', name: 'com', data: 'other.net' },
            { type: 'CNAME', name: 'example.com', data: 'example.other.net' }
        ]), 'UNCONFIRMED']
    ]) {
        await t.test(label, async t => {
            const fixture = createDnsFixture({ colocated: true });
            const query = fixture.dependencies.queryDirectlyUDP;
            const secondIP = '8.8.4.4';
            const counts = new Map();
            fixture.dependencies.queryDirectlyUDP = async (...args) => {
                const [name, serverIP, , type] = args;
                if (name === 'com' && serverIP === rootIP && type === 'NS') {
                    const referralResponse = referral('com', 'ns.com', parentIP);
                    referralResponse.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
                    referralResponse.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
                    return referralResponse;
                }
                if (name === 'example.com') {
                    const key = `${serverIP}|${type}`;
                    const count = (counts.get(key) || 0) + 1;
                    counts.set(key, count);
                    if (serverIP === parentIP && type === 'NS' && count === 1) {
                        return authoritative([{ type: 'CNAME', name, data: 'first.example.net' }]);
                    }
                    if (serverIP === secondIP) {
                        if (type === 'NS' && count === 1) return authoritative([]);
                        if (type === 'SOA' && count === 1) return response;
                        return { error: 'TIMEOUT' };
                    }
                }
                return query(...args);
            };
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.equal(body.parentDelegationUnavailable, true);
                const second = body.apexAssessment.servers.find(server => server.server === secondIP);
                assert.equal(second.status, expectedStatus);
                const observed = body.zoneApexLog.find(log => log.status === 'CNAME_OBSERVED' && log.serverIp === secondIP);
                if (expectedStatus === 'CNAME') {
                    assert.equal(second.cnameTarget, 'alias.example.net');
                    assert.equal(observed.cnameOwner, 'example.com');
                    assert.equal(observed.authoritative, true);
                    assert.ok(body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND' && log.serverIp === secondIP));
                } else {
                    assert.equal(observed, undefined);
                    assert.equal(second.cnameTarget, undefined);
                }
            });
        });
    }
});

test('親子同居の SOA 照会で NXDOMAIN と共に返った権威 CNAME を保持する', async t => {
    const fixture = createDnsFixture({ colocated: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[0] === 'example.com' && args[1] === parentIP) {
            if (args[3] === 'SOA') {
                return { ...authoritative([{ type: 'CNAME', name: 'example.com', data: 'missing.example.net' }]), rcode: 'NXDOMAIN' };
            }
            if (args[3] === 'CNAME') return { error: 'TIMEOUT' };
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.parentDelegationUnavailable, true);
        assert.equal(body.apexAssessment.servers[0].status, 'CNAME');
        assert.equal(body.apexAssessment.servers[0].cnameTarget, 'missing.example.net');
        assert.ok(body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND' && log.serverIp === parentIP));
    });
});

test('親子同居では別のサーバーの SOA を NS 欠落の根拠にしない', async t => {
    const fixture = createDnsFixture({
        colocated: true, colocatedNsResponse: authoritative([]), colocatedSoaResponse: { error: 'TIMEOUT' }
    });
    const query = fixture.dependencies.queryDirectlyUDP;
    const secondIP = '8.8.4.4';
    fixture.dependencies.queryDirectlyUDP = async (name, serverIP, cache, type, options) => {
        if (name === 'com' && serverIP === rootIP && type === 'NS') {
            const response = referral('com', 'ns.com', parentIP);
            response.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
            response.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
            return response;
        }
        return query(name, serverIP === secondIP ? childIP : serverIP, cache, type, options);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.deepEqual(body.childNsComparison.missingServers, []);
        assert.equal(body.childNsComparison.status, 'INCOMPLETE');
        assert.deepEqual(body.childNsComparison.unavailableServers.map(server => server.server), [parentIP]);
        assert.equal(body.childSoaComparison.groups[0].servers[0].server, secondIP);
    });
});

test('親子同居では複数の到達済みサーバーが一致しても全子サーバーの一致と断定しない', async t => {
    const fixture = createDnsFixture({ colocated: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    const secondIP = '8.8.4.4';
    fixture.dependencies.queryDirectlyUDP = async (name, serverIP, cache, type, options) => {
        if (name === 'com' && serverIP === rootIP && type === 'NS') {
            const response = referral('com', 'ns.com', parentIP);
            response.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
            response.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
            return response;
        }
        return query(name, serverIP === secondIP ? parentIP : serverIP, cache, type, options);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.childNsComparison.queriedServerCount, 2);
        assert.equal(body.childNsComparison.status, 'MATCH');
        assert.equal(body.childSoaComparison.status, 'MATCH');
        assert.equal(body.childNsComparison.reachedServersOnly, true);
        assert.equal(body.childSoaComparison.reachedServersOnly, true);
        const checks = body.traceLog.filter(log => log.status === 'COLOCATED_ZONE_CHECK');
        assert.equal(checks.length, 2);
        assert.ok(checks.every(log => log.childNsInfo.comparisonStatus === 'MATCH' && log.childNsInfo.reachedServersOnly));
        assert.ok(checks.every(log => log.soaMatch.comparisonStatus === 'MATCH' && log.soaMatch.reachedServersOnly && log.soaMatch.success));
    });
});

test('親子同居では到達済みサーバー内の不一致と実際の応答不足を区別する', async t => {
    for (const [label, expected] of [
        ['不一致', 'MISMATCH'], ['応答不足', 'INCOMPLETE'], ['不一致と応答不足', 'MISMATCH_INCOMPLETE']
    ]) {
        await t.test(label, async t => {
            const fixture = createDnsFixture({ colocated: true });
            const query = fixture.dependencies.queryDirectlyUDP;
            const secondIP = '8.8.4.4';
            const thirdIP = '8.8.8.9';
            fixture.dependencies.queryDirectlyUDP = async (name, serverIP, cache, type, options) => {
                if (name === 'com' && serverIP === rootIP && type === 'NS') {
                    const response = referral('com', 'ns.com', parentIP);
                    response.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
                    response.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
                    if (expected === 'MISMATCH_INCOMPLETE') {
                        response.authorities.push({ type: 'NS', name: 'com', data: 'ns3.com' });
                        response.additionals.push({ type: 'A', name: 'ns3.com', data: thirdIP });
                    }
                    return response;
                }
                if (serverIP === thirdIP && name === 'example.com' && ['NS', 'SOA'].includes(type)) {
                    return { error: 'TIMEOUT' };
                }
                if (type === 'CNAME') return authoritative([]);
                if (serverIP === secondIP && name === 'example.com' && ['NS', 'SOA'].includes(type)) {
                    if (expected === 'INCOMPLETE') return { error: 'TIMEOUT' };
                    const response = await query(name, parentIP, cache, type, options);
                    if (type === 'NS') return authoritative([{ type: 'NS', name, data: 'other.example.net' }]);
                    return { ...response, answers: response.answers.map(record => ({
                        ...record, data: { ...record.data, serial: record.data.serial + 1 }
                    })) };
                }
                return query(name, serverIP, cache, type, options);
            };
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.equal(body.childNsComparison.status, expected);
                assert.equal(body.childSoaComparison.status, expected);
                assert.equal(body.childNsComparison.reachedServersOnly, true);
                assert.equal(body.childSoaComparison.reachedServersOnly, true);
                assert.ok(body.traceLog.some(log => log.soaMatch?.comparisonStatus === expected));
                assert.deepEqual(fixture.resolutions.map(({ name }) => name), ['a.root-servers.net']);
            });
        });
    }
});

test('POST /api/trace は親の権威応答に CNAME と委任 NS があっても子の NS・SOA を検査する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] !== parentIP || args[3] !== 'NS') return response;
        return { ...response, flags: 1024, answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }] };
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(body.zoneApexLog.some(log => log.status === 'CNAME_OBSERVED'));
        assert.deepEqual(body.traceLog.map(log => log.status), ['DELEGATED', 'SUCCESS']);
        assert.ok(fixture.queries.some(query => query.serverIP === childIP && query.type === 'SOA'));
    });
});

test('POST /api/trace は先頭の委任先が CNAME でも別の委任先に頂点 NS があれば検査を続ける', async t => {
    const fixture = createDnsFixture({ cname: true, childRrsets: [[], ['ns1.example.com', 'ns2.example.com']] });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(body.zoneApexLog.some(log => log.status === 'CNAME_OBSERVED' && log.cnameOwner === 'example.com'));
        assert.ok(body.zoneApexLog.some(log => log.status === 'ZONE_CANDIDATE_FOUND'));
        assert.ok(body.traceLog.length > 0);
        assert.ok(fixture.queries.some(query => query.name === 'example.com' && query.type === 'SOA'));
    });
});

test('POST /api/trace はホスト名の CNAME を記録し、上位ゾーンの委任を検査する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    const hostQueries = [];
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[0] !== 'www.example.com') return query(...args);
        hostQueries.push(args[3]);
        return authoritative(args[3] === 'NS'
            ? [{ type: 'CNAME', name: 'www.example.com', data: 'alias.example.net' }]
            : []);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl, 'www.example.com');
        assert.deepEqual(hostQueries, ['NS', 'SOA']);
        assert.equal(body.zoneApexLog.at(-1).qname, 'example.com');
        assert.ok(body.zoneApexLog.some(log => log.status === 'CNAME_OBSERVED' && log.cnameOwner === 'www.example.com'));
        assert.ok(body.traceLog.some(log => log.status === 'SUCCESS'));
    });
});

test('POST /api/trace は委任先の CNAME を記録し、親の委任を使って検査を続ける', async t => {
    const fixture = createDnsFixture({ cname: true });
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.parentDelegationUnavailable, false);
        assert.ok(body.zoneApexLog.some(log => log.status === 'ZONE_CANDIDATE_FOUND'));
        assert.match(body.zoneApexLog.find(log => log.status === 'CNAME_OBSERVED').detail, /example\.com -> alias\.example\.net/);
        assert.ok(body.traceLog.length > 0);
        assert.ok(fixture.queries.some(query => query.serverIP === childIP && query.type === 'SOA'));
    });
});

test('委任された名前の頂点確認はサーバー別に CNAME・正常な応答・確認不能を区別する', async t => {
    const fixture = createDnsFixture({
        cname: true, childRrsets: [[], ['ns1.example.com', 'ns2.example.com']]
    });
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[0] === 'example.com') {
            if (args[3] === 'SOA') {
                return authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]);
            }
            if (args[3] === 'CNAME') return { error: 'TIMEOUT' };
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.apexAssessment.name, 'example.com');
        assert.equal(body.apexAssessment.source, 'DELEGATION');
        assert.deepEqual(body.apexAssessment.servers.map(({ server, status, cnameTarget }) =>
            [server, status, cnameTarget || null]), [
            [childIP, 'CNAME', 'alias.example.net'],
            ['8.8.4.4', 'CONFIRMED', null]
        ]);
        assert.ok(body.zoneApexLog.some(log => log.status === 'ZONE_CANDIDATE_FOUND'));
        assert.ok(!body.zoneApexLog.some(log => log.status === 'ZONE_APEX_FOUND'));
        const cnameServer = body.traceLog.find(log => log.server === childIP);
        assert.equal(cnameServer.status, 'LAME_DELEGATION_CNAME');
        assert.equal(cnameServer.nsMatch, null);
        assert.equal(cnameServer.soaMatch.cname, true);
        assert.ok(body.zoneApexLog.some(log =>
            log.status === 'APEX_CNAME_FOUND' && log.serverIp === childIP
        ));
        assert.ok(!body.childNsComparison.missingServers.some(server => server.server === childIP));
    });
});

test('SOA 照会の権威 CNAME は追加照会が失敗してもサーバー別の異常として残す', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[0] === 'example.com') {
            if (args[3] === 'SOA') return authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]);
            if (args[3] === 'CNAME') return { error: 'TIMEOUT' };
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.apexAssessment.servers[0].status, 'CNAME');
        const observed = body.zoneApexLog.find(log => log.status === 'APEX_CNAME_FOUND');
        assert.equal(observed.cnameWithNs, true);
        assert.ok(body.zoneApexLog.some(log => log.status === 'NETWORK_ERROR' && log.detail.includes('qtype: CNAME')));
    });
});

test('NXDOMAIN 応答中の対象名の権威 CNAME を各問い合わせから保持する', async t => {
    for (const type of ['NS', 'SOA', 'CNAME']) {
        await t.test(type, async t => {
            const fixture = createDnsFixture();
            const query = fixture.dependencies.queryDirectlyUDP;
            let nsQueries = 0;
            fixture.dependencies.queryDirectlyUDP = async (...args) => {
                if (args[1] === childIP && args[0] === 'example.com') {
                    if (args[3] === 'NS') nsQueries++;
                    if (args[3] === type && (type !== 'NS' || nsQueries > 1)) {
                        return { ...authoritative([{ type: 'CNAME', name: 'example.com', data: 'missing.example.net' }]), rcode: 'NXDOMAIN' };
                    }
                    if (args[3] === 'CNAME') return { error: 'TIMEOUT' };
                }
                return query(...args);
            };
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.equal(body.apexAssessment.servers[0].status, 'CNAME');
                assert.equal(body.apexAssessment.servers[0].cnameTarget, 'missing.example.net');
                assert.ok(body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND' && log.serverIp === childIP));
                if (type !== 'CNAME') {
                    assert.ok(body.zoneApexLog.some(log => log.status === 'NETWORK_ERROR' && log.detail.includes('qtype: CNAME')));
                }
            });
        });
    }
});

test('探索中の権威 CNAME は同じ委任先への後続の照会が失敗しても保持する', async t => {
    const fixture = createDnsFixture({ cname: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    let nsQueries = 0;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[0] === 'example.com') {
            if (args[3] === 'NS' && ++nsQueries > 1) return { error: 'TIMEOUT' };
            if (args[3] === 'CNAME') return { error: 'TIMEOUT' };
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.apexAssessment.servers[0].status, 'CNAME');
        assert.equal(body.apexAssessment.servers[0].cnameTarget, 'alias.example.net');
        assert.ok(body.traceLog.some(log => log.server === childIP && log.status === 'LAME_DELEGATION_TIMEOUT'));
        assert.ok(body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND'));
    });
});

test('CNAME の非権威・不適切な応答や追加照会のタイムアウトは頂点の確認不能として扱う', async t => {
    for (const [title, response] of [
        ['AA=0', { flags: 0, answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }] }],
        ['timeout', { error: 'TIMEOUT' }],
        ['empty NXDOMAIN', { ...authoritative([]), rcode: 'NXDOMAIN' }],
        ['non-authoritative NXDOMAIN CNAME', { flags: 0, rcode: 'NXDOMAIN', answers: [{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }] }],
        ['SERVFAIL CNAME', { ...authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]), rcode: 'SERVFAIL' }],
        ['NXDOMAIN synthesized DNAME', { ...authoritative([
            { type: 'DNAME', name: 'com', data: 'other.net' },
            { type: 'CNAME', name: 'example.com', data: 'example.other.net' }
        ]), rcode: 'NXDOMAIN' }],
        ['unrelated answer', authoritative([{ type: 'CNAME', name: 'other.example.com', data: 'alias.example.net' }])],
        ['parent SOA', { ...authoritative([]), authorities: [{ type: 'SOA', name: 'com', data: {} }] }]
    ]) {
        await t.test(title, async t => {
            const fixture = createDnsFixture();
            const query = fixture.dependencies.queryDirectlyUDP;
            fixture.dependencies.queryDirectlyUDP = async (...args) =>
                args[1] === childIP && args[3] === 'CNAME' ? response : query(...args);
            await withServer(t, fixture.dependencies, async baseUrl => {
                const body = await requestTrace(baseUrl);
                assert.equal(body.apexAssessment.servers[0].status, 'UNCONFIRMED');
                assert.ok(!body.apexAssessment.servers[0].cnameTarget);
            });
        });
    }
});

test('対象ゾーンの証拠がない権威否定応答を頂点 NS の欠落と断定しない', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) =>
        args[1] === childIP && args[0] === 'example.com' && ['NS', 'SOA'].includes(args[3])
            ? authoritative([]) : query(...args);
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.apexAssessment.servers[0].status, 'UNCONFIRMED');
        assert.equal(body.childNsComparison.missingServers.length, 0);
        assert.equal(body.childNsComparison.unavailableServers[0].server, childIP);
    });
});

test('SOA の項目が不足している場合は頂点の確認を完了としない', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) =>
        args[1] === childIP && args[3] === 'SOA'
            ? authoritative([{ type: 'SOA', name: 'example.com', data: {} }])
            : query(...args);
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.equal(body.apexAssessment.servers[0].status, 'UNCONFIRMED');
    });
});

test('委任先に問い合わせられない場合も親が委任した名前を保持する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) =>
        args[0] === 'example.com' && args[1] === parentIP && args[3] === 'NS'
            ? referral('example.com', 'ns.example.com', '192.0.2.1')
            : query(...args);
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.deepEqual(body.apexAssessment, { name: 'example.com', source: 'DELEGATION', servers: [] });
        assert.ok(body.zoneApexLog.some(log => log.status === 'LAME_DELEGATION_NON_PUBLIC_ADDRESS'));
        assert.deepEqual(body.traceLog, []);
    });
});

test('POST /api/trace はゾーン頂点確定後に CNAME を直接照会して検出する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] === childIP && args[3] === 'CNAME') {
            return authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]);
        }
        return response;
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const apexCname = body.zoneApexLog.find(log => log.status === 'APEX_CNAME_FOUND');
        assert.ok(apexCname);
        assert.equal(apexCname.qname, 'example.com');
        assert.equal(apexCname.cnameOwner, 'example.com');
        assert.equal(apexCname.cnameTarget, 'alias.example.net');
        assert.equal(apexCname.cnameWithNs, true);
        assert.equal(apexCname.cnameWithSoa, true);
        assert.equal(apexCname.parentLogId, body.zoneApexLog.find(log =>
            log.status === 'FOLLOW_DELEGATION' && log.qname === 'example.com').id);
        assert.ok(fixture.queries.some(query =>
            query.name === 'example.com' && query.serverIP === childIP && query.type === 'CNAME'
        ));
    });
});

test('POST /api/trace は CNAME 照会失敗を記録し、頂点と委任の結果を保持する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[3] === 'CNAME') {
            return { error: 'TIMEOUT', detail: 'no response' };
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(body.zoneApexLog.some(log =>
            log.status === 'ZONE_CANDIDATE_FOUND' && log.qname === 'example.com'
        ));
        assert.ok(body.zoneApexLog.some(log =>
            log.status === 'NETWORK_ERROR' &&
            log.detail.includes('qtype: CNAME') &&
            log.detail.includes('TIMEOUT')
        ));
        assert.ok(body.traceLog.some(log =>
            log.server === childIP && log.status === 'SUCCESS'
        ));
    });
});

test('NS と CNAME の両方がタイムアウトしても追加確認を同じ階層に記録する', async t => {
    const fixture = createDnsFixture({ timeoutChildIPs: [childIP] });
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[3] === 'CNAME') return { error: 'TIMEOUT' };
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const errors = body.zoneApexLog.filter(log => log.status === 'NETWORK_ERROR' && log.detail.includes('TIMEOUT'));
        const nsError = errors.find(log => log.detail.includes('qtype: NS'));
        const cnameError = errors.find(log => log.detail.includes('qtype: CNAME'));
        assert.equal(errors.length, 2);
        assert.ok(nsError.parentLogId);
        assert.equal(cnameError.parentLogId, nsError.parentLogId);
        assert.match(cnameError.detail, /CNAME 追加確認中のエラー/);
    });
});

test('親子同居で NS と CNAME がタイムアウトした場合も同じ階層に記録する', async t => {
    const fixture = createDnsFixture({ colocated: true });
    const query = fixture.dependencies.queryDirectlyUDP;
    const secondIP = '8.8.4.4';
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const [name, serverIP, , type] = args;
        if (name === 'com' && serverIP === rootIP && type === 'NS') {
            const response = referral('com', 'ns.com', parentIP);
            response.authorities.push({ type: 'NS', name: 'com', data: 'ns2.com' });
            response.additionals.push({ type: 'A', name: 'ns2.com', data: secondIP });
            return response;
        }
        if (name === 'example.com' && serverIP === secondIP) return { error: 'TIMEOUT' };
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const nsError = body.zoneApexLog.find(log => log.status === 'NETWORK_ERROR' && log.detail.includes(`(${secondIP}, qname: example.com, qtype: NS)`));
        const cnameError = body.zoneApexLog.find(log => log.status === 'NETWORK_ERROR' && log.detail.includes(`(${secondIP}, qname: example.com, qtype: CNAME)`));
        const parent = body.zoneApexLog.find(log => log.server === nsError.parent);
        assert.equal(body.parentDelegationUnavailable, true);
        assert.ok(parent);
        assert.equal(cnameError.parentLogId, parent.id);
    });
});

test('POST /api/trace は NS・SOA 照会に失敗した子サーバーも CNAME を確認する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (args[1] === childIP && args[0] === 'example.com') {
            if (['NS', 'SOA'].includes(args[3])) return { error: 'TIMEOUT' };
            if (args[3] === 'CNAME') {
                return {
                    ...authoritative([
                        { type: 'CNAME', name: 'example.com', data: 'alias.example.net' },
                        { type: 'NS', name: 'example.com', data: 'ns.example.com' }
                    ]),
                    authorities: [{ type: 'SOA', name: 'example.com', data: {} }]
                };
            }
        }
        return query(...args);
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const apexCname = body.zoneApexLog.find(log => log.status === 'APEX_CNAME_FOUND');
        assert.ok(body.traceLog.some(log =>
            log.server === childIP && log.status === 'LAME_DELEGATION_TIMEOUT'
        ));
        assert.ok(apexCname);
        assert.equal(apexCname.cnameTarget, 'alias.example.net');
        assert.equal(apexCname.cnameWithNs, true);
        assert.equal(apexCname.cnameWithSoa, true);
    });
});

test('POST /api/trace は DNAME で合成された CNAME をゾーン頂点違反として扱わない', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] === childIP && args[3] === 'CNAME') {
            return authoritative([
                { type: 'DNAME', name: 'com', data: 'other.net' },
                { type: 'CNAME', name: 'example.com', data: 'example.other.net' }
            ]);
        }
        return response;
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(!body.zoneApexLog.some(log => log.status === 'APEX_CNAME_FOUND'));
    });
});

test('POST /api/trace は同じ所有者または無関係な DNAME で頂点 CNAME 判定を抑止しない', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] === childIP && args[3] === 'CNAME') {
            return authoritative([
                { type: 'DNAME', name: 'example.com', data: 'other.net' },
                { type: 'DNAME', name: 'unrelated.org', data: 'other.net' },
                { type: 'CNAME', name: 'example.com', data: 'alias.example.net' }
            ]);
        }
        return response;
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(body.zoneApexLog.some(log =>
            log.status === 'APEX_CNAME_FOUND' &&
            log.cnameOwner === 'example.com' &&
            log.cnameTarget === 'alias.example.net'
        ));
    });
});

test('POST /api/trace は合成 CNAME と実 CNAME が同じ応答にあっても実 CNAME を検出する', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] === childIP && args[3] === 'CNAME') {
            return authoritative([
                { type: 'DNAME', name: 'com', data: 'other.net' },
                { type: 'CNAME', name: 'example.com', data: 'example.other.net' },
                { type: 'CNAME', name: 'example.com', data: 'alias.example.net' }
            ]);
        }
        return response;
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        assert.ok(body.zoneApexLog.some(log =>
            log.status === 'APEX_CNAME_FOUND' &&
            log.cnameOwner === 'example.com' &&
            log.cnameTarget === 'alias.example.net'
        ));
    });
});

test('POST /api/trace は非権威の SOA を CNAME 共存の根拠にしない', async t => {
    const fixture = createDnsFixture();
    const query = fixture.dependencies.queryDirectlyUDP;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        if (args[1] !== childIP) return response;
        if (args[3] === 'SOA') return { ...response, flags: 0 };
        if (args[3] === 'CNAME') {
            return authoritative([{ type: 'CNAME', name: 'example.com', data: 'alias.example.net' }]);
        }
        return response;
    };
    await withServer(t, fixture.dependencies, async baseUrl => {
        const body = await requestTrace(baseUrl);
        const apexCname = body.zoneApexLog.find(log => log.status === 'APEX_CNAME_FOUND');
        const childLog = body.traceLog.find(log => log.server === childIP);
        assert.ok(apexCname);
        assert.equal(childLog.soaMatch.ownerMatch, true);
        assert.equal(childLog.soaMatch.record, null);
        assert.equal(apexCname.cnameWithSoa, false);
    });
});

test('POST /api/trace は内部例外の詳細を隠し、失敗後に実行枠を解放する', async t => {
    const fixture = createDnsFixture();
    const queryDirectlyUDP = fixture.dependencies.queryDirectlyUDP;
    let shouldThrow = true;
    fixture.dependencies.queryDirectlyUDP = async (...args) => {
        if (shouldThrow) throw new Error('sensitive internal details');
        return queryDirectlyUDP(...args);
    };
    const loggedErrors = t.mock.method(console, 'error', () => {});

    await withServer(t, fixture.dependencies, async baseUrl => {
        const failedResponse = await fetch(`${baseUrl}/api/trace`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'example.com' })
        });
        const failedBody = await failedResponse.text();

        assert.equal(failedResponse.status, 500);
        assert.match(failedResponse.headers.get('content-type'), /^application\/json\b/);
        assert.deepEqual(JSON.parse(failedBody), {
            success: false,
            error: '内部エラーが発生しました。'
        });
        assert.doesNotMatch(failedBody, /sensitive internal details|at .*\.js/);
        assert.equal(loggedErrors.mock.callCount(), 1);

        const secondFailedResponse = await fetch(`${baseUrl}/api/trace`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'example.com' })
        });
        await secondFailedResponse.text();
        assert.equal(secondFailedResponse.status, 500);

        shouldThrow = false;
        const recoveredBody = await requestTrace(baseUrl);
        assert.equal(recoveredBody.success, true);
    });
});
