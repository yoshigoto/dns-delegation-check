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
    return context.analyzeRecords;
}

test('DNSレコード確認は期待値との差と権威サーバー間の差を優先所見にする', () => {
    const analyzeRecords = loadAnalysis();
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
    const priorities = Array.from(analysis.priority, item => `${item.category}: ${item.title}`);

    assert.ok(priorities[0].includes('期待値と現在の回答'));
    assert.ok(priorities.some(item => item.includes('権威DNS間の差異')));
    assert.ok(Array.from(analysis.other, item => item.category).includes('入力名とDNSの構造'));
});

test('CNAMEと他のRRsetの共存は同じ権威サーバーで観測した場合だけ警告する', () => {
    const analyzeRecords = loadAnalysis();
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
