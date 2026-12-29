import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

function createElement(tagName) {
    const classes = new Set();
    return {
        tagName,
        children: [],
        classList: {
            add(...names) { names.forEach(name => classes.add(name)); },
            remove(...names) { names.forEach(name => classes.delete(name)); },
            contains(name) { return classes.has(name); }
        },
        listeners: {},
        addEventListener(type, listener) {
            this.listeners[type] = listener;
        },
        append(...children) {
            this.children.push(...children);
        },
        appendChild(child) {
            this.children.push(child);
        },
        requestSubmit() {
            this.submitPromise = this.listeners.submit({ preventDefault() {} });
        },
        replaceChildren(...children) {
            this.children = children;
        }
    };
}

function getElementText(element) {
    return element.textContent !== undefined
        ? element.textContent
        : element.children.map(getElementText).join('');
}

function loadAnalysis(fetchImpl = async () => {}, search = '', savedDomain = '') {
    const elements = new Map();
    const context = {
        URL,
        URLSearchParams,
        AbortController,
        clearTimeout,
        document: {
            createElement,
            getElementById(id) {
                if (!elements.has(id)) elements.set(id, createElement());
                return elements.get(id);
            }
        },
        localStorage: {
            getItem() { return savedDomain || null; },
            setItem() {}
        },
        fetch: fetchImpl,
        setTimeout,
        window: { location: { search } }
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

test('委任チェッカーへのリンクは現在の入力名だけを引き継ぐ', () => {
    const { elements } = loadAnalysis(undefined, '', 'saved.example.com');
    const domainInput = elements.get('domain');
    const link = elements.get('delegation-check-link');
    assert.equal(link.href, '/dns-delegation-check/?domain=saved.example.com');

    domainInput.value = 'https://WWW.Example.com/path?token=secret';
    elements.get('expected-a').value = '203.0.113.10';
    domainInput.listeners.input();
    assert.equal(link.href, '/dns-delegation-check/?domain=www.example.com');

    domainInput.value = 'invalid name';
    domainInput.listeners.input();
    assert.equal(link.href, '/dns-delegation-check/');
    domainInput.value = '';
    domainInput.listeners.input();
    assert.equal(link.href, '/dns-delegation-check/');
});

test('URLの a と aaaa パラメーターを変更後のアドレスとして使う', async () => {
    const recordCheck = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['A', 'AAAA'],
        queriedServerCount: 0,
        incomplete: false,
        servers: []
    };
    const { elements } = loadAnalysis(async () => ({
        ok: true,
        json: async () => ({ success: true, recordCheck })
    }), '?domain=example.com&a=203.0.113.10,198.51.100.5&aaaa=2001:db8::10,2001:db8::20');

    await elements.get('record-check-form').submitPromise;

    const comparisons = elements.get('expected-comparisons').children;
    assert.equal(comparisons.length, 2);
    assert.equal(comparisons[0].children[1].textContent, '変更後に設定したいアドレス: 198.51.100.5, 203.0.113.10');
    assert.equal(comparisons[1].children[1].textContent, '変更後に設定したいアドレス: 2001:db8::10, 2001:db8::20');
});

test('空の domain URL パラメーターは保存済みドメインを自動検査しない', async () => {
    let fetchCalls = 0;
    const { elements } = loadAnalysis(async () => {
        fetchCalls++;
        return { ok: true, json: async () => ({ success: true }) };
    }, '?domain=', 'saved.example.com');

    await elements.get('record-check-form').submitPromise;

    assert.equal(elements.get('domain').value || '', '');
    assert.equal(fetchCalls, 0);
    assert.match(elements.get('error-message').textContent, /有効なホスト名/);
});

test('URLの A パラメーターで曖昧なゼロ埋め IPv4 アドレスを拒否する', async () => {
    let fetchCalls = 0;
    const { elements } = loadAnalysis(async () => {
        fetchCalls++;
        return { ok: true, json: async () => ({ success: true }) };
    }, '?domain=example.com&a=001.002.003.004');

    await elements.get('record-check-form').submitPromise;

    assert.equal(fetchCalls, 0);
    assert.match(elements.get('error-message').textContent, /001\.002\.003\.004/);
});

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
    assert.ok(Array.from(analysis.priority, item => item.category).includes('権威 DNS サーバーごとの違い'));
    assert.ok(Array.from(analysis.other, item => item.category).includes('ドメインの管理範囲'));
    const serverDifference = analysis.priority.find(item => item.category === '権威 DNS サーバーごとの違い');
    assert.match(serverDifference.confirmation, /各サーバーの値を見比べ.*意図した違いか/);
    const zoneApexNotice = analysis.other.find(item => item.category === 'ドメインの管理範囲');
    assert.equal(zoneApexNotice.title, '入力した名前はゾーン頂点ではありません');
    assert.match(zoneApexNotice.detail, /入力した名前 www\.example\.com は、ゾーン頂点 example\.com ではありません/);
    assert.match(zoneApexNotice.detail, /NS や SOA での「この種類のレコードはありません \(NO_DATA\)」/);
    assert.doesNotMatch(zoneApexNotice.detail, /該当レコードなし/);
    assert.match(zoneApexNotice.confirmation, /表示されたゾーン頂点 example\.com を入力して再確認/);
});

test('概要に入力名とゾーン頂点を分けて表示する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: [],
        queriedServerCount: 0,
        servers: []
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };

    renderRecordCheck(recordCheck, expected);
    let metadata = elements.get('summary').children[1];
    assert.equal(metadata.tagName, 'dl');
    assert.deepEqual(metadata.children.map(item => item.children.map(child => [child.tagName, child.textContent])), [
        [['dt', '入力した名前'], ['dd', 'www.example.com']],
        [['dt', 'ゾーン頂点（DNS 設定の基準となる名前）'], ['dd', 'example.com']],
        [['dt', '確認した権威 DNS サーバーの接続先 IP アドレス'], ['dd', '0 件']],
        [['dt', '親の委任 NS と子の権威 NS'], ['dd', '未確認']]
    ]);

    renderRecordCheck({ ...recordCheck, zoneApex: null }, expected);
    metadata = elements.get('summary').children[1];
    assert.equal(metadata.children[1].children[1].textContent, '特定できません');
});

test('確認不足は優先所見だけに表示し、その他の確認結果に重複させない', () => {
    const { analyzeRecords } = loadAnalysis();
    const analysis = analyzeRecords({
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['A'],
        queriedServerCount: 1,
        incomplete: true,
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns.example.com',
            records: [{
                type: 'A',
                status: 'TIMEOUT',
                authoritative: false,
                answers: []
            }]
        }]
    }, { A: [], AAAA: [], invalid: { A: [], AAAA: [] } });

    assert.equal(analysis.priority.filter(item => item.category === '確認不足').length, 1);
    assert.ok(!analysis.other.some(item => item.category === '確認範囲'));
});

test('確認不足の詳細は項目ごとに改行して表示する', () => {
    const { analyzeRecords, renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['A', 'AAAA'],
        queriedServerCount: 1,
        incomplete: true,
        unavailableServers: [],
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns.example.com',
            records: [
                { type: 'A', status: 'TIMEOUT', authoritative: false, answers: [] },
                { type: 'AAAA', status: 'SERVFAIL', authoritative: true, answers: [] }
            ]
        }]
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };
    const finding = analyzeRecords(recordCheck, expected).priority.find(item => item.category === '確認不足');
    assert.equal(finding.detail.split('\n').length, 2);
    assert.ok(!finding.detail.includes(';'));
    assert.match(finding.confirmation, /サーバー名・レコード種別・状態/);

    renderRecordCheck(recordCheck, expected);
    const detail = elements.get('priority-findings').children[0].children[1];
    assert.equal(detail.className, 'finding-detail');
    assert.equal(detail.textContent.split('\n').length, 2);
});

test('回答を得られない場合と比較用 IP 未指定の場合に確認先を示す', () => {
    const { analyzeRecords } = loadAnalysis();
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };
    const base = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: [],
        queriedServerCount: 0,
        incomplete: false,
        servers: []
    };

    const noServers = analyzeRecords(base, expected).priority.find(item => item.category === '確認不足');
    assert.match(noServers.confirmation, /入力した名前の綴り.*委任 NS の設定/);

    const unavailable = analyzeRecords({
        ...base,
        unavailableServers: [{ server: 'ns1.example.com', reason: 'LAME_DELEGATION_NO_NS_IP_ADDRESS' }]
    }, expected).priority.find(item => item.category === '確認不足');
    assert.match(unavailable.detail, /IP アドレスを取得できません/);
    assert.match(unavailable.confirmation, /NS 名の A\/AAAA・Glue/);

    const noExpected = analyzeRecords({
        ...base,
        queriedServerCount: 1,
        servers: [{ server: '192.0.2.1', records: [] }]
    }, expected).other.find(item => item.category === '変更後の IP アドレス');
    assert.equal(noExpected.detail, '現在の権威 DNS サーバーの回答を表示しています。');
    assert.match(noExpected.confirmation, /変更作業の際に設定した IPv4\/IPv6 アドレスを入力/);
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
    assert.ok(splitConfig.priority.some(item => item.category === '権威 DNS サーバーごとの違い'));
    assert.ok(!splitConfig.priority.some(item => item.category === 'DNS のルール'));
    const cnameFinding = splitConfig.other.find(item => item.category === 'DNS レコード');
    assert.match(cnameFinding.confirmation, /参照先の名前を入力して別途確認/);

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
    const conflict = conflictingConfig.priority.find(item => item.category === 'DNS のルール');
    assert.ok(conflict);
    assert.match(conflict.detail, /CNAME と A \(IPv4\) の両方が回答されました/);
    assert.match(conflict.confirmation, /DNS 管理画面で CNAME と他のレコードのどちらを残すか/);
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
    assert.equal(panels[0].children[0].textContent, 'A (IPv4)');
    assert.equal(panels[0].children[1].textContent, '変更後に設定したいアドレス: 203.0.113.10');
    assert.match(panels[0].children[2].textContent, /2 件で、指定した値と異なります/);
    assert.equal(panels[0].children[3].children[0].children[0].children[0].children[0].textContent, '権威 DNS サーバー名 / 接続先 IP アドレス');
    assert.equal(panels[0].children[3].children[0].children[0].children[0].children[1].textContent, '権威 DNS サーバーの回答');
    const rows = panels[0].children[3].children[0].children[1].children;
    assert.equal(rows.length, 3);
    assert.equal(rows[0].children[0].textContent, 'ns1.example.com (192.0.2.1)');
    assert.deepEqual(Array.from(rows, row => row.className), ['match', 'mismatch', 'mismatch']);
    assert.match(panels[0].children[4].textContent, /「不一致」の接続先.*「未取得」の接続先/);
});

test('サマリーに親の委任 NS と子の権威 NS の比較結果を表示する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const base = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: [],
        queriedServerCount: 1,
        incomplete: false,
        servers: []
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };

    renderRecordCheck({
        ...base,
        parentChildNsComparison: {
            checkedServerCount: 1,
            matchingServerCount: 1,
            mismatchingServerCount: 0
        }
    }, expected);
    assert.equal(
        elements.get('summary').children[1].children[3].children[1].textContent,
        '一致（1/1 台）'
    );

    renderRecordCheck({
        ...base,
        parentNsComparison: {
            missingServers: [{ server: '192.0.2.10', serverName: 'parent.example' }],
            unavailableServers: []
        },
        parentChildNsComparison: {
            checkedServerCount: 1,
            matchingServerCount: 1,
            mismatchingServerCount: 0,
            unconfirmedServers: [{ server: '192.0.2.11', serverName: 'ns2.example.com' }]
        }
    }, expected);
    assert.equal(
        elements.get('summary').children[1].children[3].children[1].textContent,
        '一部未確認（照合できた 1/1 台は一致、親の委任情報を確認できない親サーバー 1 台、比較できない子の権威 DNS サーバー 1 台）'
    );

    renderRecordCheck({
        ...base,
        parentChildNsComparison: {
            checkedServerCount: 2,
            matchingServerCount: 1,
            mismatchingServerCount: 1,
            groups: [],
            unconfirmedServers: []
        }
    }, expected);
    assert.equal(
        elements.get('summary').children[1].children[3].children[1].textContent,
        '不一致（1/2 台）'
    );

    renderRecordCheck({
        ...base,
        parentDelegationUnavailable: true,
        parentChildNsComparison: null
    }, expected);
    const unavailableSummary = elements.get('summary').children[1].children[3].children[1];
    assert.equal(
        getElementText(unavailableSummary),
        '比較できません'
    );
    assert.equal(unavailableSummary.children.length, 0);
});

test('ゾーン頂点の NS 回答の下に親の委任 NS を表示し、非頂点では表示しない', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['NS'],
        queriedServerCount: 2,
        incomplete: false,
        servers: ['192.0.2.1', '192.0.2.2'].map(server => ({
            server,
            records: [{ type: 'NS', status: 'NO_DATA', rcode: 'NOERROR', authoritative: true, answers: [] }]
        })),
        parentNsComparison: {
            groups: [{
                nsNames: ['ns1.example.com', 'ns2.example.com'],
                servers: [{ server: '192.0.2.10', serverName: 'parent.example' }]
            }],
            missingServers: [],
            unavailableServers: []
        }
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };
    const parentRows = () => elements.get('server-results').children.flatMap(card =>
        card.children[1].children[0].children.filter(row =>
            row.children[0].textContent === '参考：親の委任にある NS 名'));

    renderRecordCheck(recordCheck, expected);
    for (const row of parentRows()) {
        assert.equal(row.children[0].textContent, '参考：親の委任にある NS 名');
        const entry = row.children[1].children[0];
        assert.equal(entry.children[0].textContent, '親の権威 DNS サーバー: parent.example (192.0.2.10)');
        assert.equal(entry.children[1].textContent, '親が持つ委任 NS 名: ns1.example.com, ns2.example.com');
    }

    recordCheck.parentNsComparison.groups.push({
        nsNames: ['ns3.example.com'],
        servers: [{ server: '192.0.2.11', serverName: 'parent2.example' }]
    });
    recordCheck.parentNsComparison.missingServers.push(
        { server: '192.0.2.12', serverName: 'parent3.example' },
        { server: '192.0.2.14', serverName: 'parent5.example' }
    );
    recordCheck.parentNsComparison.unavailableServers.push({ server: '192.0.2.13', serverName: 'parent4.example' });
    renderRecordCheck(recordCheck, expected);
    assert.deepEqual(parentRows()[0].children[1].children.map(entry => entry.children.map(value => value.textContent)), [
        [
            '親の権威 DNS サーバー: parent.example (192.0.2.10)',
            '親が持つ委任 NS 名: ns1.example.com, ns2.example.com'
        ],
        [
            '親の権威 DNS サーバー: parent2.example (192.0.2.11)',
            '親が持つ委任 NS 名: ns3.example.com'
        ],
        [
            '親の権威 DNS サーバー: parent3.example (192.0.2.12), parent5.example (192.0.2.14)',
            '親が返した委任 NS 名: なし'
        ],
        [
            '親の権威 DNS サーバー: parent4.example (192.0.2.13)',
            '親の委任情報: 取得できません'
        ]
    ]);

    recordCheck.name = 'www.example.com';
    renderRecordCheck(recordCheck, expected);
    assert.equal(parentRows().length, 0);

    recordCheck.name = 'example.com';
    recordCheck.parentDelegationUnavailable = true;
    renderRecordCheck(recordCheck, expected);
    const unavailableDelegation = parentRows()[0].children[1].children[0].children[0];
    assert.equal(
        getElementText(unavailableDelegation),
        '親の委任情報: 取得できません（親子ゾーンが同じ権威 DNS サーバーで提供されています。）'
    );

    recordCheck.parentDelegationUnavailable = false;
    recordCheck.parentNsComparison = null;
    renderRecordCheck(recordCheck, expected);
    assert.equal(parentRows()[0].children[1].children[0].children[0].textContent, '親の委任情報: 確認できません');
});

test('親子 NS の不一致をゾーン頂点と比較元ごとの具体的な差分で表示する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: ['A'],
        queriedServerCount: 1,
        incomplete: false,
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns1.example.com',
            records: [{
                type: 'A', status: 'ANSWER', rcode: 'NOERROR', authoritative: true,
                answers: [{ type: 'A', name: 'www.example.com', data: '203.0.113.10' }]
            }]
        }],
        parentChildNsComparison: {
            checkedServerCount: 1,
            matchingServerCount: 0,
            mismatchingServerCount: 1,
            groups: [{
                parentNs: ['ns1.example.com', 'old.example.net'],
                childNs: ['ns1.example.com', 'new.example.net'],
                combinedParentDelegations: false,
                parentServers: [{ server: '192.0.2.10', serverName: 'parent.example' }],
                childServers: [{ server: '192.0.2.1', serverName: 'ns1.example.com' }]
            }, {
                parentNs: ['ns1.example.com', 'new.example.net'],
                childNs: ['ns1.example.com', 'new.example.net'],
                combinedParentDelegations: true,
                parentServers: [],
                childServers: [{ server: '192.0.2.2', serverName: 'new.example.net' }]
            }],
            unconfirmedServers: [{ server: '192.0.2.3', serverName: 'ns3.example.com' }]
        }
    };
    const expected = { A: ['203.0.113.10'], AAAA: [], invalid: { A: [], AAAA: [] } };
    renderRecordCheck(recordCheck, expected);

    assert.equal(elements.get('summary').children[0].className, 'verdict warning');
    assert.equal(elements.get('summary').children[0].textContent, 'DNS 設定の確認が必要です');
    assert.equal(elements.get('priority-section').hidden, false);
    const finding = elements.get('priority-findings').children[0];
    assert.equal(finding.className, 'finding warning');
    assert.equal(
        finding.children[0].textContent,
        '[親子間の NS 名の不一致] 親の委任と、一部の権威 DNS サーバーの設定が一致していません。'
    );
    assert.equal(finding.children.length, 3);
    const details = finding.children[1].children;
    assert.equal(details[0].textContent, '対象ゾーン: example.com');
    assert.equal(details[1].textContent, '確認した子サーバー: ns1.example.com (192.0.2.1)');
    assert.equal(details[2].textContent, '比較した親サーバー: parent.example (192.0.2.10)');
    assert.deepEqual(details[3].children.map(item => item.textContent), [
        '親と子の両方にある: ns1.example.com',
        '親のみにある: old.example.net',
        '子のみにある: new.example.net'
    ]);
    assert.equal(details[5].textContent, '比較した親の委任: 取得できた親の委任 NS 名をまとめたもの');
    assert.deepEqual(details[6].children.map(item => item.textContent), [
        '親と子の両方にある: ns1.example.com, new.example.net',
        '親のみにある: なし',
        '子のみにある: なし'
    ]);
    assert.equal(details[7].textContent, '比較できなかったサーバー: ns3.example.com (192.0.2.3)');
    assert.equal(finding.children[2].className, 'finding-confirmation');
    assert.match(finding.children[2].textContent, /「親のみにある」「子のみにある」NS 名/);
    assert.ok(!elements.get('other-findings').children.some(item =>
        item.children[0].textContent.includes('親子間の NS 名の不一致')));

    renderRecordCheck({
        ...recordCheck,
        parentChildNsComparison: { checkedServerCount: 1, matchingServerCount: 1, mismatchingServerCount: 0 }
    }, expected);
    assert.equal(elements.get('summary').children[0].className, 'verdict success');
    assert.equal(elements.get('priority-section').hidden, true);
    assert.equal(elements.get('priority-findings').children.length, 0);
});

test('親子 NS の比較が不十分な場合は理由と確認先を優先所見に表示する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const comparison = {
        checkedServerCount: 1,
        matchingServerCount: 1,
        mismatchingServerCount: 0,
        groups: [],
        unconfirmedServers: []
    };
    const base = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['A'],
        queriedServerCount: 1,
        incomplete: false,
        servers: [{
            server: '192.0.2.1',
            records: [{ type: 'A', status: 'ANSWER', authoritative: true, answers: [
                { type: 'A', name: 'example.com', data: '203.0.113.10' }
            ] }]
        }],
        parentChildNsComparison: comparison
    };
    const expected = { A: ['203.0.113.10'], AAAA: [], invalid: { A: [], AAAA: [] } };
    const cases = [
        {
            overrides: { parentNsComparison: { missingServers: [{ server: '192.0.2.10' }] } },
            detail: /一部未確認[\s\S]*委任 NS 名を確認できなかった親サーバー: 192\.0\.2\.10/
        },
        {
            overrides: { parentNsComparison: { unavailableServers: [{ server: '192.0.2.11' }] } },
            detail: /一部未確認[\s\S]*委任情報を取得できなかった親サーバー: 192\.0\.2\.11/
        },
        {
            overrides: { parentChildNsComparison: {
                ...comparison, unconfirmedServers: [{ server: '192.0.2.12', serverName: 'ns2.example.com' }]
            } },
            detail: /一部未確認[\s\S]*比較できなかった子サーバー: ns2\.example\.com \(192\.0\.2\.12\)/
        },
        { overrides: { parentChildNsComparison: null }, detail: /親の委任 NS と子の権威 NS: 未確認/ },
        {
            overrides: { parentDelegationUnavailable: true, parentChildNsComparison: comparison },
            detail: /親の委任 NS と子の権威 NS: 比較できません/
        }
    ];
    for (const { overrides, detail } of cases) {
        renderRecordCheck({ ...base, ...overrides }, expected);
        assert.equal(elements.get('summary').children[0].className, 'verdict info');
        assert.equal(elements.get('priority-section').hidden, false);
        const finding = elements.get('priority-findings').children[0];
        assert.equal(finding.className, 'finding notice');
        assert.match(finding.children[0].textContent, /親子間の NS 名の確認不足/);
        assert.match(getElementText(finding.children[1]), detail);
        if (overrides.parentDelegationUnavailable) {
            assert.equal(finding.children[2].className, 'finding-confirmation');
            assert.match(finding.children[2].textContent, /親子ゾーンが同じ権威 DNS サーバーで提供.*構成が意図したものか/);
        } else {
            assert.equal(finding.children[2].className, 'finding-confirmation');
            assert.match(finding.children[2].textContent, /権威 DNS サーバーごとの回答.*ゾーン頂点に NS があるか.*CNAME になっていないか/s);
        }
    }
});

test('親子 NS を一つも比較できない場合はゾーン頂点への NS 問い合わせ結果を表示する', () => {
    const { analyzeRecords, renderRecordCheck, elements } = loadAnalysis();
    const recordCheck = {
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['NS'],
        incomplete: false,
        parentChildNsComparison: null,
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns1.example.com',
            records: [{ type: 'NS', status: 'NO_DATA', authoritative: true, answers: [] }]
        }, {
            server: '192.0.2.2',
            serverName: 'ns2.example.com',
            records: [{ type: 'NS', status: 'TIMEOUT', authoritative: false, answers: [] }]
        }]
    };
    const expected = { A: [], AAAA: [], invalid: { A: [], AAAA: [] } };
    const finding = analyzeRecords(recordCheck, expected).priority.find(item =>
        item.category === '親子間の NS 名の確認不足');
    assert.match(finding.detail, /比較に必要な情報がそろわず/);
    assert.match(finding.detail, /ns1\.example\.com \(192\.0\.2\.1\): この種類のレコードはありません \(NO_DATA\) \(AA=1\)/);
    assert.match(finding.detail, /ns2\.example\.com \(192\.0\.2\.2\): 応答がありません \(TIMEOUT\) \(権威応答を確認できません\)/);
    renderRecordCheck(recordCheck, expected);
    const renderedFinding = elements.get('priority-findings').children.find(item =>
        item.children[0].textContent.includes('親子間の NS 名の確認不足'));
    assert.equal(getElementText(renderedFinding.children[1]), finding.detail);

    const nonApexFinding = analyzeRecords({ ...recordCheck, name: 'www.example.com' }, expected)
        .priority.find(item => item.category === '親子間の NS 名の確認不足');
    assert.match(nonApexFinding.detail, /比較に必要な情報がそろわず/);
    assert.doesNotMatch(nonApexFinding.detail, /ゾーン頂点の NS の問い合わせ結果/);
});

test('期待値比較は接続先 IP ごとに判定し、権威サーバー名と IP を併記する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const servers = ['ns1.example.com', 'ns2.example.com', 'ns3.example.com'].flatMap((serverName, index) => [
        `192.0.2.${index + 1}`,
        `2001:db8::${index + 1}`
    ].map(server => ({
        server,
        serverName,
        records: [{
            type: 'A',
            status: 'ANSWER',
            authoritative: true,
            answers: [{ type: 'A', name: 'www.example.com', data: '198.51.100.10' }]
        }]
    })));

    renderRecordCheck({
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: ['A'],
        queriedServerCount: 6,
        incomplete: false,
        servers
    }, { A: ['203.0.113.10'], AAAA: [], invalid: { A: [], AAAA: [] } });

    const summary = elements.get('summary');
    const comparison = elements.get('expected-comparisons').children[0];
    const rows = comparison.children[3].children[0].children[1].children;
    assert.equal(summary.children[1].children[2].children[0].textContent, '確認した権威 DNS サーバーの接続先 IP アドレス');
    assert.equal(summary.children[1].children[2].children[1].textContent, '6 件');
    assert.match(comparison.children[2].textContent, /確認した 6 件の接続先 IP アドレスのうち 6 件で、指定した値と異なります/);
    assert.equal(rows.length, 6);
    assert.equal(rows[0].children[0].textContent, 'ns1.example.com (192.0.2.1)');
    assert.equal(rows[1].children[0].textContent, 'ns1.example.com (2001:db8::1)');
    assert.ok(Array.from(rows, row => row.children[0].textContent).every(value => value.includes('(')));
});

test('空の DNS 応答はステータスを保持し、NODATA と DNS エラーを区別する', () => {
    const { renderRecordCheck, elements } = loadAnalysis();
    const types = ['A', 'AAAA', 'NS', 'SOA', 'CNAME'];
    const statuses = {
        A: { status: 'NO_DATA', rcode: 'NOERROR', authoritative: true },
        AAAA: {
            status: 'SERVFAIL', rcode: 'SERVFAIL', authoritative: true,
            detail: '再帰処理に失敗しました'
        },
        NS: { status: 'NXDOMAIN', rcode: 'NXDOMAIN', authoritative: true },
        SOA: { status: 'TIMEOUT', rcode: null, authoritative: false, detail: '応答なし' },
        CNAME: { status: 'NON_AUTHORITATIVE', rcode: 'NOERROR', authoritative: false }
    };
    renderRecordCheck({
        name: 'www.example.com',
        zoneApex: 'example.com',
        queryTypes: types,
        queriedServerCount: 1,
        incomplete: true,
        unavailableServers: [],
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns.example.com',
            records: types.map(type => ({ type, answers: [], ...statuses[type] }))
        }]
    }, { A: [], AAAA: [], invalid: { A: [], AAAA: [] } });

    const rows = elements.get('server-results').children[0].children[1].children[0].children;
    assert.equal(rows.length, types.length);
    const recordRows = rows;
    for (const [index, type] of types.entries()) {
        const valueCell = recordRows[index].children[1];
        assert.match(valueCell.children[0].textContent, new RegExp(statuses[type].status));
        if (statuses[type].detail) {
            assert.equal(valueCell.children[1].textContent, statuses[type].detail);
        } else {
            assert.equal(valueCell.children.length, 1);
        }
    }
    assert.match(recordRows[0].children[1].children[0].textContent, /この種類のレコードはありません/);
    assert.match(recordRows[2].children[1].children[0].textContent, /入力した名前が見つかりません/);
    assert.equal(recordRows[0].children[1].children.length, 1);
    assert.match(recordRows[1].children[1].children[0].textContent, /SERVFAIL/);
});

test('不正な期待 IP アドレスがあれば DNS 問い合わせを開始せず、成功表示を残さない', async () => {
    let fetchCalls = 0;
    const { elements, renderRecordCheck } = loadAnalysis(async () => {
        fetchCalls++;
        return { ok: true, json: async () => ({ success: true }) };
    });
    elements.get('domain').value = 'example.com';
    elements.get('expected-a').value = '203.0.113.10, 203.0.113.999, 001.002.003.004';
    elements.get('summary').classList.add('visible');

    await elements.get('record-check-form').listeners.submit({ preventDefault() {} });

    assert.equal(fetchCalls, 0);
    assert.match(elements.get('error-message').textContent, /IPv4 アドレス: 203\.0\.113\.999/);
    assert.match(elements.get('error-message').textContent, /IPv4 アドレス: 001\.002\.003\.004/);
    assert.equal(elements.get('summary').classList.contains('visible'), false);

    renderRecordCheck({
        name: 'example.com',
        zoneApex: 'example.com',
        queryTypes: ['A'],
        queriedServerCount: 1,
        incomplete: false,
        servers: [{
            server: '192.0.2.1',
            serverName: 'ns.example.com',
            records: [{
                type: 'A', status: 'ANSWER', authoritative: true, answers: [
                    { type: 'A', name: 'example.com', data: '203.0.113.10' }
                ]
            }]
        }]
    }, { A: ['203.0.113.10'], AAAA: [], invalid: { A: ['203.0.113.999'], AAAA: [] } });
    assert.ok(!elements.get('summary').children[0].className.includes('success'));
    assert.notEqual(elements.get('summary').children[0].textContent, '指定した IP アドレスと DNS の回答が一致しました');
});

test('不正な期待 IPv6 アドレスが混在する場合も DNS 問い合わせを開始しない', async () => {
    let fetchCalls = 0;
    const { elements } = loadAnalysis(async () => {
        fetchCalls++;
        return { ok: true, json: async () => ({ success: true }) };
    });
    elements.get('domain').value = 'example.com';
    elements.get('expected-aaaa').value = '2001:db8::10, 2001:db8::gggg';

    await elements.get('record-check-form').listeners.submit({ preventDefault() {} });

    assert.equal(fetchCalls, 0);
    assert.match(elements.get('error-message').textContent, /IPv6 アドレス: 2001:db8::gggg/);
});
