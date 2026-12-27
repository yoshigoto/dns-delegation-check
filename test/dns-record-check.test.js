import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

function createElement() {
    return {
        children: [],
        classList: { add() {}, remove() {} },
        addEventListener() {},
        append(...children) {
            this.children.push(...children);
        },
        appendChild(child) {
            this.children.push(child);
        },
        replaceChildren(...children) {
            this.children = children;
        }
    };
}

function loadAnalysis() {
    const elements = new Map();
    const context = {
        URL,
        URLSearchParams,
        document: {
            createElement,
            getElementById(id) {
                if (!elements.has(id)) elements.set(id, createElement());
                return elements.get(id);
            }
        },
        localStorage: {
            getItem() { return null; },
            setItem() {}
        },
        window: { location: { search: '' } }
    };
    const html = fs.readFileSync(new URL('../dns-record-check/index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
    vm.runInNewContext(script, context);
    return {
        analyzeRecords: context.analyzeRecords,
        renderRecordCheck: context.renderRecordCheck,
        elements
    };
}

test('DNSレコード確認は期待値との差と権威サーバー間の差を優先所見にする', () => {
    const { analyzeRecords } = loadAnalysis();
    const types = ['A', 'AAAA', 'NS', 'SOA', 'CNAME'];
    const makeServer = (server, address) => ({
        server,
        serverName: '',
        records: types.map(type => ({
            type,
            status: type === 'A' ? 'ANSWER' : 'NO_DATA',
            authoritative: true,
            answers: type === 'A' ? [{
                type: 'A', name: 'www.example.com', data: address
            }] : []
        }))
    });
    const recordCheck = {
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: types,
        queriedServerCount: 2,
        incomplete: false,
        servers: [makeServer('192.0.2.1', '203.0.113.10'), makeServer('192.0.2.2', '203.0.113.20')]
    };

    const analysis = analyzeRecords(recordCheck, {
        A: ['203.0.113.10'],
        AAAA: [],
        invalid: { A: [], AAAA: [] }
    });
    assert.equal(analysis.expectedComparisons.length, 1);
    assert.equal(analysis.expectedComparisons[0].type, 'A');
    assert.equal(analysis.expectedComparisons[0].mismatchCount, 1);
    assert.deepEqual(Array.from(analysis.expectedComparisons[0].rows, row => row.state), ['match', 'mismatch']);
    assert.ok(Array.from(analysis.priority, item => item.category).includes('権威DNS間の差異'));
    assert.ok(Array.from(analysis.other, item => item.category).includes('入力名とDNSの構造'));
});

test('CNAMEと他のRRsetの共存は同じ権威サーバーで観測した場合だけ警告する', () => {
    const { analyzeRecords } = loadAnalysis();
    const makeServer = (server, address, cname) => ({
        server,
        serverName: '',
        records: ['A', 'AAAA', 'NS', 'SOA', 'CNAME'].map(type => ({
            type,
            status: type === 'A' && address || type === 'CNAME' && cname ? 'ANSWER' : 'NO_DATA',
            rcode: 'NOERROR',
            authoritative: true,
            answers: type === 'A' && address
                ? [{ type: 'A', name: 'www.example.com', data: address }]
                : type === 'CNAME' && cname
                    ? [{ type: 'CNAME', name: 'www.example.com', data: 'target.example.net' }]
                    : []
        }))
    });
    const recordCheck = {
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: ['A', 'AAAA', 'NS', 'SOA', 'CNAME'],
        queriedServerCount: 2,
        incomplete: false,
        servers: [makeServer('192.0.2.1', '', true), makeServer('192.0.2.2', '203.0.113.20', false)]
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };

    const splitConfig = analyzeRecords(recordCheck, expected);
    assert.ok(splitConfig.priority.some(item => item.category === '権威DNS間の差異'));
    assert.ok(!splitConfig.priority.some(item => item.category === 'DNS仕様と現在の設定'));

    recordCheck.servers[0] = {
        ...recordCheck.servers[0],
        records: recordCheck.servers[0].records.map(record => record.type === 'A'
            ? { ...record, status: 'ANSWER', answers: [
                { type: 'CNAME', name: 'www.example.com', data: 'target.example.net' },
                { type: 'A', name: 'www.example.com', data: '203.0.113.10' }
            ] }
            : record)
    };
    const conflictingConfig = analyzeRecords(recordCheck, expected);
    assert.ok(conflictingConfig.priority.some(item => item.category === 'DNS仕様と現在の設定'));
});

test('期待値の不一致はレコード種別ごとのテーブルに集約しサーバーごとに判定する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: ['A', 'AAAA', 'NS', 'SOA', 'CNAME'],
        queriedServerCount: 3,
        incomplete: false,
        servers: [
            { server: '192.0.2.1', serverName: 'ns1.example.com', records: [
                { type: 'A', status: 'ANSWER', rcode: 'NOERROR', authoritative: true, answers: [
                    { type: 'A', name: 'www.example.com', data: '203.0.113.10' }
                ] }
            ] },
            { server: '192.0.2.2', serverName: 'ns2.example.com', records: [
                { type: 'A', status: 'ANSWER', rcode: 'NOERROR', authoritative: true, answers: [
                    { type: 'A', name: 'www.example.com', data: '203.0.113.20' }
                ] }
            ] },
            { server: '192.0.2.3', serverName: 'ns3.example.com', records: [
                { type: 'A', status: 'ANSWER', rcode: 'NOERROR', authoritative: true, answers: [
                    { type: 'A', name: 'www.example.com', data: '203.0.113.20' }
                ] }
            ] }
        ]
    };

    renderRecordCheck(recordCheck, {
        A: ['203.0.113.10'],
        AAAA: [],
        invalid: { A: [], AAAA: [] }
    });

    const panels = elements.get('expected-comparisons').children;
    assert.equal(panels.length, 1);
    assert.equal(panels[0].children[0].textContent, 'A レコード');
    assert.equal(panels[0].children[1].textContent, '期待値: 203.0.113.10');
    assert.match(panels[0].children[2].textContent, /2 台で不一致/);
    assert.equal(panels[0].children[3].children[0].children[0].children[0].children[1].textContent, '得られた回答');
    const rows = panels[0].children[3].children[0].children[1].children;
    assert.equal(rows.length, 3);
    assert.deepEqual(Array.from(rows, row => row.className), ['match', 'mismatch', 'mismatch']);
});
