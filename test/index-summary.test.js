import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import { summarizeRfc9471Referral } from '../dns-delegation-check.js';

function createElement() {
    return {
        children: [],
        className: '',
        innerHTML: '',
        textContent: '',
        style: {},
        classList: {
            add() {},
            remove() {}
        },
        appendChild(child) {
            this.children.push(child);
        }
    };
}

function loadBuildSummary() {
    const domainInput = createElement();
    const summaryPanel = createElement();
    const context = {
        URL,
        URLSearchParams,
        localStorage: {
            getItem() {
                return null;
            },
            setItem() {}
        },
        document: {
            createElement,
            getElementById(id) {
                return id === 'domain' ? domainInput : summaryPanel;
            }
        }
    };
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*)<\/script>/)[1];

    vm.runInNewContext(script, context);
    return {
        buildSummary: context.buildSummary,
        summaryPanel
    };
}

function loadPageWithSearch(search = '', fetchImpl, savedDomain = '') {
    const domainInput = createElement();
    domainInput.listeners = {};
    domainInput.addEventListener = (type, listener) => { domainInput.listeners[type] = listener; };
    const recordCheckLink = createElement();
    const summaryPanel = createElement();
    const resultContainer = createElement();
    const localStorageValues = new Map();
    const alerts = [];
    if (savedDomain) localStorageValues.set('dns-delegation-check-domain', savedDomain);
    const context = {
        URL,
        URLSearchParams,
        AbortController,
        setTimeout,
        clearTimeout,
        localStorage: {
            getItem(key) {
                return localStorageValues.get(key) || null;
            },
            setItem(key, value) {
                localStorageValues.set(key, value);
            }
        },
        fetch: fetchImpl || (async () => ({
            json: async () => ({
                success: true,
                zoneApexLog: [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }],
                traceLog: [{ status: 'SUCCESS', detail: '委任は正常です。' }]
            })
        })),
        window: { location: { search } },
        alert(message) {
            alerts.push(message);
        },
        document: {
            createElement,
            getElementById(id) {
                if (id === 'domain') return domainInput;
                if (id === 'record-check-link') return recordCheckLink;
                if (id === 'summary-panel') return summaryPanel;
                if (id === 'result-container') return resultContainer;
                return null;
            }
        }
    };
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*)<\/script>/)[1];

    vm.runInNewContext(script, context);
    return {
        domainInput,
        recordCheckLink,
        summaryPanel,
        resultContainer,
        alerts,
        localStorageValues,
        startTrace: context.startTrace,
        normalizeUserDomain: context.normalizeUserDomain,
        renderLogTree: context.renderLogTree,
        renderGlueInfo: context.renderGlueInfo,
        buildNsAddressRows: context.buildNsAddressRows,
        summarizeNsAddressRows: context.summarizeNsAddressRows,
        summarizeGlueConsistency: context.summarizeGlueConsistency,
        buildDualLogView: context.buildDualLogView
    };
}

test('レコード変更チェッカーへのリンクは現在の入力名を引き継ぐ', () => {
    const { domainInput, recordCheckLink } = loadPageWithSearch('', undefined, 'saved.example.com');
    assert.equal(recordCheckLink.href, '/dns-record-check/?domain=saved.example.com');

    domainInput.value = 'https://WWW.Example.com/path?token=secret';
    domainInput.listeners.input();
    assert.equal(recordCheckLink.href, '/dns-record-check/?domain=www.example.com');

    domainInput.value = 'invalid name';
    domainInput.listeners.input();
    assert.equal(recordCheckLink.href, '/dns-record-check/');
    domainInput.value = '';
    domainInput.listeners.input();
    assert.equal(recordCheckLink.href, '/dns-record-check/');
});

test('入力検証は TLD 名を受け付けるが localhost を拒否する', () => {
    const { normalizeUserDomain } = loadPageWithSearch();
    assert.equal(normalizeUserDomain(' COM. '), 'com');
    assert.equal(normalizeUserDomain('localhost'), '');
});

test('アンダースコアを含む DNS 名を正規化し、ラベルの制限を維持する', () => {
    const { normalizeUserDomain } = loadPageWithSearch();
    assert.equal(normalizeUserDomain(' _ACME-Challenge.office.ipsj-tokai.jp. '), '_acme-challenge.office.ipsj-tokai.jp');
    assert.equal(normalizeUserDomain('https://_acme-challenge.example/path'), '_acme-challenge.example');
    assert.equal(normalizeUserDomain(`${'_'.repeat(63)}.example`), `${'_'.repeat(63)}.example`);
    assert.equal(normalizeUserDomain(`${'_'.repeat(64)}.example`), '');
    const maxLengthName = `${'_'.repeat(63)}.${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(61)}`;
    assert.equal(normalizeUserDomain(maxLengthName), maxLengthName);
    assert.equal(normalizeUserDomain(`${maxLengthName}c`), '');
    assert.equal(normalizeUserDomain('_acme..example'), '');
    assert.equal(normalizeUserDomain('-_acme.example'), '');
    assert.equal(normalizeUserDomain('_acme-.example'), '');
});

test('アンダースコアを含むゾーン頂点を概要と探索ログに表示する', () => {
    const { buildDualLogView, summaryPanel } = loadPageWithSearch();
    const target = createElement();
    const apex = '_acme-challenge.office.example';
    buildDualLogView(
        [{ status: 'ZONE_APEX_FOUND', qname: apex, detail: `ゾーン頂点を確定: ${apex}。` }],
        [{ status: 'SUCCESS', detail: '委任は正常です。' }],
        target
    );
    assert.equal(summaryPanel.children[0].textContent, '✅  正常: 正しく委任されています');
    assert.ok(getElementText(summaryPanel).includes(apex));
    assert.ok(getElementText(target).includes(`ゾーン頂点: ${apex}`));
});

test('アンダースコアを含む入力名を API に送信する', async () => {
    let submittedDomain;
    const { domainInput, startTrace } = loadPageWithSearch('', async (url, options) => {
        submittedDomain = JSON.parse(options.body).domain;
        return { json: async () => ({
            success: true,
            zoneApexLog: [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: _acme.example.com。' }],
            traceLog: [{ status: 'SUCCESS' }]
        }) };
    });
    domainInput.value = '_ACME.example.com.';

    await startTrace();

    assert.equal(submittedDomain, '_acme.example.com');
});

test('入力名が CNAME の場合は先頭ラベルを一つ削って再試行し、経緯を所見に表示する', async () => {
    const submittedDomains = [];
    const cnameEntry = {
        status: 'CNAME_FOUND',
        qname: 'www.example.com',
        cnameOwner: 'www.example.com',
        cnameTarget: 'alias.example.net',
        server: '8.8.8.8',
        detail: '入力名は CNAME (www.example.com -> alias.example.net) です。'
    };
    const { domainInput, summaryPanel, resultContainer, startTrace } = loadPageWithSearch('', async (_url, options) => {
        const domain = JSON.parse(options.body).domain;
        submittedDomains.push(domain);
        const isInitial = domain === 'www.example.com';
        return {
            json: async () => ({
                success: true,
                zoneApexLog: isInitial
                    ? [
                        {
                            status: 'FOLLOW_DELEGATION', qname: 'example.com', server: 'ns.parent',
                            nsResolutionWarning: { names: ['ns.failed.example'] },
                            nsAddressResolutions: [
                                { nsName: 'ns.failed.example', status: 'FAILED', resolvedIps: [], referralServer: '192.0.2.53' }
                            ]
                        },
                        {
                            status: 'NETWORK_ERROR', qname: 'www.example.com', server: 'ns.failed',
                            detail: 'ゾーン頂点探索中のエラー (192.0.2.1, qname: www.example.com, qtype: NS): TIMEOUT'
                        },
                        cnameEntry
                    ]
                    : [{ status: 'ZONE_APEX_FOUND', qname: domain, detail: `ゾーン頂点を確定: ${domain}。` }],
                traceLog: []
            })
        };
    });
    domainInput.value = 'www.example.com';

    await startTrace();

    assert.deepEqual(submittedDomains, ['www.example.com', 'example.com']);
    assert.match(getElementText(summaryPanel), /www\.example\.com -> alias\.example\.net/);
    assert.match(getElementText(summaryPanel), /www\.example\.com の先頭ラベルを削除し、example\.com を再試行しました/);
    assert.match(getElementText(summaryPanel), /初回調査で警告・エラーを 2 件記録/);
    const wrapper = resultContainer.children.find(element => element.className === 'dual-log-layout');
    const initialLog = wrapper.children.find(element => getElementText(element).includes('初回調査ログ: www.example.com'));
    assert.ok(initialLog);
    assert.match(getElementText(initialLog), /NETWORK_ERROR[\s\S]*ns\.failed[\s\S]*TIMEOUT/);
    assert.match(getElementText(initialLog), /CNAME_FOUND[\s\S]*www\.example\.com -> alias\.example\.net/);
    assert.match(getElementText(initialLog), /委任先 NS の名前解決に失敗しました: ns\.failed\.example/);
    assert.match(getElementText(initialLog), /名前解決の状態: FAILED/);
});

test('再試行先も CNAME の場合は再度ラベルを削らず両方の結果を表示する', async () => {
    const submittedDomains = [];
    const { domainInput, summaryPanel, resultContainer, startTrace } = loadPageWithSearch('', async (_url, options) => {
        const domain = JSON.parse(options.body).domain;
        submittedDomains.push(domain);
        const initial = domain === 'www.example.com';
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [
                    { status: 'FOLLOW_DELEGATION', qname: initial ? 'example.com' : 'com' },
                    {
                        status: 'CNAME_FOUND', qname: domain, cnameOwner: domain,
                        cnameTarget: 'alias.example.net',
                        detail: `入力名は CNAME (${domain} -> alias.example.net) です。`
                    }
                ],
                traceLog: []
            })
        };
    });
    domainInput.value = 'www.example.com';

    await startTrace();

    assert.deepEqual(submittedDomains, ['www.example.com', 'example.com']);
    assert.match(getElementText(summaryPanel), /検査対象外: 入力名は CNAME/);
    assert.match(getElementText(resultContainer), /初回調査ログ: www\.example\.com/);
    assert.match(getElementText(resultContainer), /example\.com -> alias\.example\.net/);
});

test('初回調査の通信エラーとログを英語でも表示する', () => {
    const { context, elements } = loadPage('en');
    const result = createElement();
    const cnameEntry = {
        status: 'CNAME_FOUND', cnameOwner: 'www.example.com', cnameTarget: 'alias.example.net',
        detail: '入力名は CNAME (www.example.com -> alias.example.net) です。'
    };
    context.buildDualLogView(
        [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }], [], result,
        false, null, null, null, null, {
            originalName: 'www.example.com', retriedName: 'example.com', cnameEntry,
            initialZoneApexLog: [
                { status: 'NETWORK_ERROR', server: 'ns.failed', detail: 'ゾーン頂点探索中のエラー (TIMEOUT)' },
                cnameEntry
            ],
            initialTraceLog: []
        }
    );

    assert.match(getElementText(elements.get('summary-panel')), /initial investigation recorded 1 warning/);
    assert.match(getElementText(result), /Initial investigation log: www\.example\.com/);
    assert.match(getElementText(result), /Zone apex discovery error \(TIMEOUT\)/);
});

test('再試行後も初回調査の NS 名前解決の失敗と詳細を日英で表示する', () => {
    for (const [lang, warning, heading, resolution, source] of [
        ['ja', /初回調査で警告・エラーを 1 件記録/, /委任先 NS の名前解決に失敗しました: ns\.failed\.example/, /名前解決の状態: NXDOMAIN/, /委任元: 192\.0\.2\.53/],
        ['en', /initial investigation recorded 1 warning/, /Could not resolve delegated name server\(s\): ns\.failed\.example/, /Resolution status: NXDOMAIN/, /Delegation from: 192\.0\.2\.53/]
    ]) {
        const { context, elements } = loadPage(lang);
        const result = createElement();
        const cnameEntry = {
            status: 'CNAME_FOUND', cnameOwner: 'www.example.com', cnameTarget: 'alias.example.net',
            detail: '入力名は CNAME (www.example.com -> alias.example.net) です。'
        };
        const initialZoneApexLog = [{
            status: 'FOLLOW_DELEGATION', qname: 'example.com', server: 'ns.parent',
            nsResolutionWarning: { names: ['ns.failed.example'] },
            nsAddressResolutions: [
                { nsName: 'ns.failed.example', status: 'NXDOMAIN', resolvedIps: [], referralServer: '192.0.2.53' },
                { nsName: 'ns.alias.example', status: 'CNAME', canonicalName: 'ns.target.example', resolvedIps: ['192.0.2.1'] }
            ]
        }, cnameEntry];
        const retryLog = [{
            status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。',
            nsAddressResolutions: [{ nsName: 'ns.retry.example', status: 'FAILED', resolvedIps: [] }]
        }];
        context.buildDualLogView(retryLog, [], result, false, null, null, null, null, {
            originalName: 'www.example.com', retriedName: 'example.com', cnameEntry,
            initialZoneApexLog, initialTraceLog: []
        });

        assert.match(getElementText(elements.get('summary-panel')), warning);
        const wrapper = result.children.find(element => element.className === 'dual-log-layout');
        const initial = wrapper.children.find(element => getElementText(element).includes(
            lang === 'ja' ? '初回調査ログ: www.example.com' : 'Initial investigation log: www.example.com'
        ));
        const initialText = getElementText(initial);
        assert.match(initialText, heading);
        assert.match(initialText, resolution);
        assert.match(initialText, source);
        assert.match(initialText, /ns\.alias\.example/);
        assert.match(initialText, /CNAME → ns\.target\.example \(192\.0\.2\.1\)/);
        const ids = collectElements(result).map(element => element.id).filter(Boolean);
        assert.ok(ids.includes('initial-parent-ns-resolution-zone-0'));
        assert.ok(ids.includes('parent-ns-resolution-zone-0'));
        assert.equal(new Set(ids).size, ids.length);
    }
});

test('入力名以外の CNAME 探索ログでは再試行しない', async () => {
    const submittedDomains = [];
    const { domainInput, startTrace } = loadPageWithSearch('', async (_url, options) => {
        const domain = JSON.parse(options.body).domain;
        submittedDomains.push(domain);
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [
                    { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
                    {
                        status: 'CNAME_FOUND', qname: 'www.example.com',
                        cnameOwner: 'other.example.com', cnameTarget: 'alias.example.net', detail: '別名'
                    }
                ],
                traceLog: []
            })
        };
    });
    domainInput.value = 'www.example.com';

    await startTrace();

    assert.deepEqual(submittedDomains, ['www.example.com']);
});

test('CNAME の再試行が HTTP エラーを返した場合も初回所見と失敗を表示する', async () => {
    let requestCount = 0;
    const { domainInput, summaryPanel, startTrace } = loadPageWithSearch('', async () => {
        requestCount++;
        return {
            json: async () => requestCount === 1
                ? {
                    success: true,
                    zoneApexLog: [
                        { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
                        {
                            status: 'CNAME_FOUND', qname: 'www.example.com',
                            cnameOwner: 'www.example.com', cnameTarget: 'alias.example.net',
                            detail: '入力名は CNAME (www.example.com -> alias.example.net) です。'
                        }
                    ],
                    traceLog: []
                }
                : { success: false, error: 'リクエストが多すぎます。しばらく待ってから再度お試しください。' }
        };
    });
    domainInput.value = 'www.example.com';

    await startTrace();

    const summary = getElementText(summaryPanel);
    assert.equal(requestCount, 2);
    assert.match(summary, /www\.example\.com -> alias\.example\.net/);
    assert.match(summary, /www\.example\.com の先頭ラベルを削除し、example\.com を再試行しました/);
    assert.match(summary, /再試行に失敗しました: リクエストが多すぎます/);
});

test('CNAME の再試行で通信エラーになった場合も初回所見と失敗を表示する', async () => {
    let requestCount = 0;
    const { domainInput, summaryPanel, startTrace } = loadPageWithSearch('', async () => {
        requestCount++;
        if (requestCount === 2) throw new TypeError('network down');
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [
                    { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
                    {
                        status: 'CNAME_FOUND', qname: 'www.example.com',
                        cnameOwner: 'www.example.com', cnameTarget: 'alias.example.net',
                        detail: '入力名は CNAME (www.example.com -> alias.example.net) です。'
                    }
                ],
                traceLog: []
            })
        };
    });
    domainInput.value = 'www.example.com';

    await startTrace();

    const summary = getElementText(summaryPanel);
    assert.equal(requestCount, 2);
    assert.match(summary, /www\.example\.com -> alias\.example\.net/);
    assert.match(summary, /再試行に失敗しました: 再試行中に通信エラーが発生しました/);
});

test('探索を続けたゾーン頂点の CNAME は警告と所見に表示し、先頭ラベルを削って再試行しない', async () => {
    const submittedDomains = [];
    const detail = 'CNAME (example.com -> alias.example.net) を検出しました。参照先は追跡せず、探索を続けます。 (9.9.9.9)';
    const { domainInput, summaryPanel, startTrace } = loadPageWithSearch('', async (_url, options) => {
        submittedDomains.push(JSON.parse(options.body).domain);
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [
                    { status: 'FOLLOW_DELEGATION', qname: 'com', server: 'a.root' },
                    { status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com', server: 'ns.com', detail },
                    { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' }
                ],
                traceLog: [{ status: 'SUCCESS', detail: '委任は正常です。' }]
            })
        };
    });
    domainInput.value = 'example.com';
    await startTrace();
    assert.deepEqual(submittedDomains, ['example.com']);
    assert.match(summaryPanel.children[0].textContent, /要確認: ゾーン頂点で CNAME/);
    assert.match(getElementText(summaryPanel), /検出された所見.*example\.com -> alias\.example\.net.*RFC 違反.*ゾーン頂点に CNAME が設定されています/s);
    assert.doesNotMatch(getElementText(summaryPanel), /CNAME と SOA|CNAME と NS/);
    const { context, elements } = loadPage('en');
    assert.match(context.translateDetail(detail, 'CNAME_OBSERVED'), /example\.com -> alias\.example\.net.*without following/);
    const target = createElement();
    context.buildDualLogView([
        { status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com', server: 'ns.com', detail },
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' }
    ], [], target);
    assert.match(getElementText(target), /CNAME_OBSERVED/);
    assert.match(getElementText(target), /example\.com -> alias\.example\.net/);
    assert.match(getElementText(target), /warning\(s\)\/error\(s\)/);
    assert.match(getElementText(elements.get('summary-panel')), /Review needed: A CNAME.*Findings.*RFC violations.*CNAME is configured at a zone apex/s);
});

test('ゾーン頂点の CNAME 共存と必須レコードの欠落を所見と分けて表示する', () => {
    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com',
            serverIp: '192.0.2.1', cnameWithSoa: false, cnameWithNs: true
        },
        {
            status: 'SUCCESS', server: '192.0.2.1',
            soaMatch: {
                zone: 'example.com', success: true, ownerMatch: true,
                record: { owner: 'example.com' }
            }
        }
    ], false, null, {
        status: 'MATCH',
        groups: [{ nsNames: ['ns1.example.com'] }],
        missingServers: []
    });

    const findingsTitle = summaryPanel.children.find(element => element.textContent === '検出された所見');
    const violationsTitle = summaryPanel.children.find(element => element.textContent === 'RFC 違反');
    assert.ok(findingsTitle);
    assert.ok(violationsTitle);
    assert.ok(summaryPanel.children.indexOf(violationsTitle) > summaryPanel.children.indexOf(findingsTitle));
    const violationList = summaryPanel.children[summaryPanel.children.indexOf(violationsTitle) + 1];
    assert.match(getElementText(violationList), /ゾーン頂点に CNAME が設定されています.*RFC 2181 §10\.1/);
    assert.match(getElementText(violationList), /CNAME と SOA が共存しています.*RFC 2181 §10\.1/);
    assert.match(getElementText(violationList), /CNAME と NS が共存しています.*RFC 2181 §10\.1/);

    buildSummary([
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'LAME_DELEGATION_NO_AUTHORITY_SOA',
            soaMatch: { zone: 'example.com', authoritative: true, soaPresent: false }
        }
    ], false, null, {
        status: 'NO_RRSET',
        groups: [],
        missingServers: [{ server: 'ns1.example.com' }]
    });
    const missingViolations = getElementText(summaryPanel);
    assert.match(missingViolations, /ゾーン頂点に必須の SOA がありません.*RFC 1034 §4\.2\.1/);
    assert.match(missingViolations, /ゾーン頂点に必須の NS がありません.*RFC 1034 §4\.2\.1/);
});

test('ゾーン頂点確定後に検出した CNAME を RFC 違反として表示する', () => {
    const logs = [
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'APEX_CNAME_FOUND',
            qname: 'example.com',
            serverIp: '9.9.9.9',
            cnameOwner: 'example.com',
            cnameTarget: 'alias.example.net',
            cnameWithNs: true,
            cnameWithSoa: false,
            detail: 'ゾーン頂点 example.com の CNAME (example.com -> alias.example.net) を追加確認で検出しました。 (9.9.9.9)'
        }
    ];
    const { context, elements } = loadPage('en');

    context.buildSummary(logs);

    const summary = getElementText(elements.get('summary-panel'));
    assert.match(summary, /RFC violations.*A CNAME is configured at a zone apex \(RFC 2181 §10\.1\)/s);
    assert.match(summary, /example\.com -> alias\.example\.net/);
    assert.match(context.translateDetail(logs[1].detail, logs[1].status), /authoritative CNAME.*name being checked/);

    context.buildSummary([...logs, {
        status: 'SUCCESS',
        server: '9.9.9.9',
        soaMatch: { zone: 'example.com', ownerMatch: true, record: null, authoritative: false }
    }]);
    assert.doesNotMatch(
        getElementText(elements.get('summary-panel')),
        /CNAME coexists with an SOA record/
    );

    context.buildSummary([...logs, {
        status: 'SUCCESS',
        server: '9.9.9.9',
        soaMatch: { zone: 'example.com', ownerMatch: true, record: { owner: 'com' }, authoritative: true }
    }]);
    assert.doesNotMatch(
        getElementText(elements.get('summary-panel')),
        /CNAME coexists with an SOA record/
    );

    context.buildSummary([logs[0], { ...logs[1], cnameWithSoa: true }]);
    assert.match(
        getElementText(elements.get('summary-panel')),
        /CNAME coexists with an SOA record.*CNAME coexists with an NS record/s
    );
});

test('ゾーン頂点 CNAME があるサーバーの正常な委任ログに注意書きを添える', () => {
    const zoneApexLog = [
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'APEX_CNAME_FOUND',
            qname: 'example.com',
            serverIp: '9.9.9.9',
            cnameOwner: 'example.com',
            cnameTarget: 'alias.example.net',
            detail: 'ゾーン頂点 example.com の CNAME (example.com -> alias.example.net) を追加確認で検出しました。 (9.9.9.9)'
        }
    ];
    for (const [language, note] of [
        ['ja', '委任照合は正常ですが、権威 CNAME 応答は正常なゾーン頂点と両立しません。'],
        ['en', 'Delegation checks passed, but an authoritative CNAME response is incompatible with a normal zone apex.']
    ]) {
        const { context } = loadPage(language);
        const target = createElement();
        context.buildDualLogView(zoneApexLog, [{
            status: 'SUCCESS',
            server: '9.9.9.9',
            detail: '正しく委任できています。'
        }], target);
        assert.ok(getElementText(target).includes(note), language);
    }
});

test('最終的なゾーン頂点を確定できなくても探索途中の頂点 CNAME 違反を表示する', () => {
    const logs = [
        { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
        {
            status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com',
            cnameTarget: 'alias.example.net', server: 'ns.example.com',
            cnameWithSoa: true, cnameWithNs: true,
            detail: 'CNAME (example.com -> alias.example.net) を検出しました。参照先は追跡せず、探索を続けます。 (192.0.2.1)'
        },
        { status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS', qname: 'child.example.com', detail: '委任先 NS の IP アドレスを取得できません。' }
    ];
    for (const [lang, heading, cname, soa, ns] of [
        ['ja', 'RFC 違反', 'ゾーン頂点に CNAME が設定されています', 'CNAME と SOA が共存しています', 'CNAME と NS が共存しています'],
        ['en', 'RFC violations', 'A CNAME is configured at a zone apex', 'A CNAME coexists with an SOA record', 'A CNAME coexists with an NS record']
    ]) {
        const { context, elements } = loadPage(lang);
        context.buildSummary(logs);
        const summary = getElementText(elements.get('summary-panel'));
        for (const text of [heading, cname, soa, ns]) assert.ok(summary.includes(text), text);
        assert.ok(summary.includes('example.com -> alias.example.net'));
        assert.doesNotMatch(summary, /必須の (SOA|NS) がありません|The required (SOA|NS) record is missing/);
    }

    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'CNAME_OBSERVED', qname: 'www.example.com', cnameOwner: 'www.example.com' },
        { status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS', qname: 'example.com' }
    ]);
    assert.doesNotMatch(getElementText(summaryPanel), /RFC 違反/);
});

test('CNAME と SOA の共存はサーバーと所有者名の両方が一致する場合のみ表示する', () => {
    const render = (soaServer, soaZone) => {
        const { buildSummary, summaryPanel } = loadBuildSummary();
        buildSummary([
            { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
            {
                status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com',
                serverIp: '192.0.2.1', cnameWithSoa: false
            },
            { status: 'ZONE_APEX_FOUND', qname: 'child.example.com', detail: 'ゾーン頂点を確定: child.example.com。' },
            {
                status: 'SUCCESS', server: soaServer,
                soaMatch: { zone: soaZone, ownerMatch: true, record: { owner: soaZone } }
            }
        ]);
        return getElementText(summaryPanel);
    };

    assert.doesNotMatch(render('192.0.2.1', 'child.example.com'), /CNAME と SOA が共存/);
    assert.doesNotMatch(render('192.0.2.2', 'example.com'), /CNAME と SOA が共存/);
    assert.match(render('192.0.2.1', 'EXAMPLE.COM.'), /CNAME と SOA が共存/);
});

test('上位ゾーンを検査するとき、ホスト名や別の所有者の CNAME を頂点の違反としない', () => {
    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'CNAME_OBSERVED', qname: 'www.example.com', cnameOwner: 'www.example.com' },
        { status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'alias.example.net' },
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' }
    ]);
    assert.doesNotMatch(getElementText(summaryPanel), /CNAME|RFC 2181/);
});

test('委任先ゾーン頂点の CNAME では再試行しない', async () => {
    const submittedDomains = [];
    const { domainInput, summaryPanel, startTrace } = loadPageWithSearch('', async (_url, options) => {
        submittedDomains.push(JSON.parse(options.body).domain);
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [
                    { status: 'FOLLOW_DELEGATION', qname: 'com', server: 'a.root' },
                    { status: 'FOLLOW_DELEGATION', qname: 'example.com', server: 'ns.com' },
                    {
                        status: 'DELEGATED_CNAME_FOUND',
                        qname: 'example.com',
                        cnameOwner: 'example.com',
                        cnameTarget: 'alias.example.net',
                        server: 'ns.example.com',
                        detail: '委任先で入力名の CNAME (example.com -> alias.example.net) を検出しました。'
                    }
                ],
                traceLog: []
            })
        };
    });
    domainInput.value = 'example.com';

    await startTrace();

    assert.deepEqual(submittedDomains, ['example.com']);
    assert.match(getElementText(summaryPanel), /要確認: 入力名への委任がある一方、委任先が CNAME を返しました/);
});

for (const [status, message] of [
    [429, 'リクエストが多すぎます。しばらく待ってから再度お試しください。'],
    [503, 'サーバーが混み合っています。しばらく待ってから再度お試しください。']
]) {
    test(`JSON以外のHTTP ${status}応答を画面向けメッセージに変換する`, async () => {
        const { domainInput, resultContainer, startTrace } = loadPageWithSearch('', async () => ({
            status,
            headers: { get: () => 'text/html' },
            json: async () => {
                throw new SyntaxError('Unexpected token <');
            }
        }));
        domainInput.value = 'example.com';

        await startTrace();

        assert.equal(resultContainer.children[0].textContent, message);
    });
}

test('調査開始時に前回の検査結果サマリーをリセットする', async () => {
    let panelStateDuringFetch;
    const { domainInput, summaryPanel, startTrace } = loadPageWithSearch('', async () => {
        panelStateDuringFetch = { html: summaryPanel.innerHTML, visible: summaryPanel.visible };
        throw new TypeError('network down');
    });
    summaryPanel.innerHTML = '<div>前回の結果</div>';
    summaryPanel.visible = true;
    summaryPanel.classList = {
        add(name) { if (name === 'visible') summaryPanel.visible = true; },
        remove(name) { if (name === 'visible') summaryPanel.visible = false; }
    };
    domainInput.value = 'example.com';

    await startTrace();

    assert.deepEqual(panelStateDuringFetch, { html: '', visible: false });
    assert.equal(summaryPanel.innerHTML, '');
    assert.equal(summaryPanel.visible, false);
});

function renderVerdict(logData, parentDelegationUnavailable = false, parentNsComparison = null, childNsComparison = null) {
    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary(logData, parentDelegationUnavailable, parentNsComparison, childNsComparison);
    return summaryPanel.children[0].textContent;
}

function loadPage(lang) {
    const elements = new Map([
        ['language-switch', { ...createElement(), addEventListener() {} }],
        ['domain', { ...createElement(), value: 'example.com' }],
        ['summary-panel', createElement()]
    ]);
    const context = {
        URL,
        URLSearchParams,
        localStorage: { getItem: () => null, setItem() {} },
        document: {
            documentElement: { lang },
            createElement,
            title: '',
            getElementById(id) {
                return elements.get(id) || null;
            }
        },
        window: {
            location: {
                origin: 'https://example.test',
                pathname: '/dns-delegation-check/',
                search: '?source=test'
            }
        }
    };
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
    vm.runInNewContext(script, context);
    return { context, elements };
}

function getElementText(element) {
    return [element.textContent, ...element.children.map(getElementText)].join('\n');
}

test('頂点確認は概要で集約し、サーバーごとの結果は子の応答詳細に表示する', () => {
    const logs = [
        { status: 'FOLLOW_DELEGATION', qname: 'example.com', server: 'ns.com' },
        { status: 'ZONE_CANDIDATE_FOUND', qname: 'example.com', detail: '検査対象の名前: example.com。親ゾーンの委任情報を使用して検査します。' }
    ];
    const assessment = {
        name: 'example.com', source: 'DELEGATION',
        servers: [
            { server: '9.9.9.9', serverName: 'ns1.example.com', status: 'CNAME', cnameTarget: 'alias.example.net' },
            { server: '8.8.4.4', serverName: 'ns2.example.com', status: 'CONFIRMED' },
            { server: '1.1.1.1', serverName: 'ns3.example.com', status: 'UNCONFIRMED' }
        ]
    };
    for (const [language, expected] of [
        ['ja', ['検査対象の名前', '頂点確認', '確認済み 1/3 台（CNAME 1 台、確認不能 1 台）', '異常検出']],
        ['en', ['Name being checked', 'Apex confirmation', 'Confirmed: 1/3 (CNAME: 1, unconfirmed: 1)', 'Issues found']]
    ]) {
        const { context, elements } = loadPage(language);
        const target = createElement();
        context.buildDualLogView(logs, [], target, false, [], null, null, null, null, assessment);
        const summaryText = getElementText(elements.get('summary-panel'));
        const childPanel = target.children[0].children[3];
        const childText = getElementText(childPanel);
        for (const value of expected) {
            assert.ok(summaryText.includes(value), `${language} summary: ${value}`);
        }
        for (const value of ['9.9.9.9', '8.8.4.4', '1.1.1.1']) {
            assert.doesNotMatch(summaryText, new RegExp(value.replaceAll('.', '\\.')));
            assert.ok(childText.includes(value), `${language} child response: ${value}`);
        }
        assert.doesNotMatch(summaryText, /alias\.example\.net/);
        assert.ok(childText.includes('alias.example.net'));
        assert.ok(childText.includes(language === 'ja' ? 'サーバー別の頂点確認' : 'Apex confirmation by server'));
        assert.doesNotMatch(`${summaryText}\n${childText}`, /ゾーン頂点を確定|Zone apex identified|example\.com.*\(ゾーン頂点\)|example\.com.*\(zone apex\)/);
    }
});

test('頂点を確認できない場合は正常と表示しない', () => {
    const { context, elements } = loadPage('ja');
    context.buildSummary(
        [{ status: 'ZONE_CANDIDATE_FOUND', qname: 'example.com' }],
        false, null, null, [], null,
        { name: 'example.com', source: 'DELEGATION', servers: [{ server: '9.9.9.9', status: 'UNCONFIRMED' }] }
    );
    assert.match(elements.get('summary-panel').children[0].textContent, /頂点を確認できません/);
});

test('サーバー別の頂点確認がない権威 CNAME も探索の所見として表示する', async t => {
    const observed = {
        status: 'CNAME_OBSERVED', qname: 'example.com', cnameOwner: 'example.com',
        cnameTarget: 'alias.example.net', server: 'ns.example.com', serverIp: '9.9.9.9',
        authoritative: true,
        detail: 'CNAME (example.com -> alias.example.net) を検出しました。参照先は追跡せず、探索を続けます。 (9.9.9.9)'
    };
    const logs = [
        { status: 'FOLLOW_DELEGATION', qname: 'example.com' },
        observed,
        { status: 'ZONE_CANDIDATE_FOUND', qname: 'example.com' }
    ];
    for (const [label, servers] of [
        ['確認対象のサーバーなし', []],
        ['別のサーバーのみ確認', [{ server: '8.8.4.4', status: 'CONFIRMED' }]]
    ]) {
        await t.test(label, () => {
            for (const [lang, heading, verdict] of [
                ['ja', '検出された所見', '探索中に委任された名前の権威 CNAME'],
                ['en', 'Findings', 'An authoritative CNAME was detected for a delegated name']
            ]) {
                const { context, elements } = loadPage(lang);
                context.buildSummary(logs, false, null, null, [], null, {
                    name: 'example.com', source: 'DELEGATION', servers
                });
                const text = getElementText(elements.get('summary-panel'));
                assert.ok(text.includes(heading), lang);
                assert.ok(text.includes(verdict), lang);
                assert.ok(text.includes('example.com -> alias.example.net'), lang);
            }
        });
    }

    await t.test('非権威応答は所見に含めない', () => {
        const { context, elements } = loadPage('ja');
        context.buildSummary([logs[0], { ...observed, authoritative: false }, logs[2]],
            false, null, null, [], null, { name: 'example.com', source: 'DELEGATION', servers: [] });
        assert.doesNotMatch(getElementText(elements.get('summary-panel')), /alias\.example\.net/);
    });

    await t.test('委任追跡が循環しても所見を保持する', () => {
        const { context, elements } = loadPage('ja');
        context.buildSummary([...logs, {
            status: 'LAME_DELEGATION_NO_ZONE', server: '9.9.9.9', detail: '追跡済みのサーバーです。'
        }], false, null, null, [], null, { name: 'example.com', source: 'DELEGATION', servers: [] });
        const text = getElementText(elements.get('summary-panel'));
        assert.match(text, /検出された所見/);
        assert.match(text, /example\.com -> alias\.example\.net/);
        assert.match(text, /LAME_DELEGATION_NO_ZONE/);
    });

    await t.test('同じサーバーの確認結果があれば従来どおり判定する', () => {
        const { context, elements } = loadPage('ja');
        context.buildSummary(logs, false, null, null, [], null, {
            name: 'example.com', source: 'DELEGATION',
            servers: [{ server: '9.9.9.9', status: 'CONFIRMED' }]
        });
        assert.doesNotMatch(getElementText(elements.get('summary-panel')), /alias\.example\.net/);
    });
});

test('委任先の CNAME 応答を SOA 欠落や単独の RFC 違反と断定しない', () => {
    const { context, elements } = loadPage('ja');
    context.buildSummary([
        { status: 'ZONE_CANDIDATE_FOUND', qname: 'example.com' },
        { status: 'LAME_DELEGATION_CNAME', server: '9.9.9.9',
            soaMatch: { zone: 'example.com', authoritative: true, soaPresent: false } }
    ], false, null, null, [], null, {
        name: 'example.com', source: 'DELEGATION',
        servers: [{ server: '9.9.9.9', status: 'CNAME', cnameTarget: 'alias.example.net' }]
    });
    const text = getElementText(elements.get('summary-panel'));
    assert.match(text, /CNAME 1 台/);
    assert.doesNotMatch(text, /頂点に必須の SOA がありません|RFC 違反/);
});

test('親権威サーバー間の NS RRset 不一致と比較不足を要点に反映する', () => {
    const logs = [
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '正しく委任できています。' }
    ];
    assert.match(renderVerdict(logs, false, { status: 'MISMATCH' }), /親の権威サーバー間で委任 NS RRset が一致しません/);
    assert.match(renderVerdict(logs, false, { status: 'INCOMPLETE' }), /親の権威サーバー全台で委任 NS RRset が一致するか確認できませんでした/);
});

test('子権威サーバー間の NS RRset 不一致と比較不足を要点に反映する', () => {
    const logs = [
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '正しく委任できています。' }
    ];
    const mismatch = {
        status: 'MISMATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [{ nsNames: [] }, { nsNames: [] }]
    };
    const incomplete = {
        status: 'INCOMPLETE',
        queriedServerCount: 2,
        respondingServerCount: 1,
        groups: [{ nsNames: ['ns1.example.com'], servers: [{ server: '192.0.2.1' }] }],
        missingServers: [],
        unavailableServers: [{ server: '192.0.2.2', error: 'UNEXPECTED_RESPONSE', detail: 'rcode: REFUSED' }]
    };

    assert.match(renderVerdict(logs, false, null, mismatch), /子の権威サーバー間で NS RRset が一致しません/);
    assert.match(renderVerdict(logs, false, null, incomplete), /子の権威サーバー全台で NS RRset が一致するか確認できませんでした/);

    const partialMismatch = {
        ...incomplete,
        status: 'MISMATCH_INCOMPLETE',
        queriedServerCount: 3,
        respondingServerCount: 2,
        groups: [...incomplete.groups, { nsNames: ['ns2.example.com'], servers: [{ server: '192.0.2.3' }] }]
    };
    for (const [comparison, lang, summaryText, detailText] of [
        [incomplete, 'ja', /比較不完全（理由：一部で比較可能な NS 応答なし、1\/2 台で取得）/, /比較可能な NS 応答を取得できなかったため/],
        [incomplete, 'en', /Incomplete \(reason: some servers had no comparable NS response; 1\/2 comparable\)/, /comparable NS responses were unavailable/],
        [partialMismatch, 'ja', /不一致・一部で比較可能な NS 応答なし（2\/3 台で取得）/, /比較可能な NS 応答を取得できませんでした/],
        [partialMismatch, 'en', /Mismatch; some servers had no comparable NS response \(2\/3 comparable\)/, /comparable NS responses were unavailable/]
    ]) {
        const { context, elements } = loadPage(lang);
        context.buildSummary(logs, false, null, comparison);
        const summaryPanel = elements.get('summary-panel');
        assert.match(getElementText(summaryPanel), summaryText);
        if (comparison.status === 'MISMATCH_INCOMPLETE') {
            assert.match(summaryPanel.children[0].textContent, lang === 'ja'
                ? /異なり、一部のサーバーからは比較に使える NS 応答が得られませんでした/
                : /different NS RRsets, and some did not provide usable NS responses/);
        }
        const target = createElement();
        context.renderChildNsRrsetComparison(comparison, target);
        assert.match(getElementText(target), detailText);
    }
});

test('SOA の比較不完全の詳細に比較できない理由を日英で表示する', () => {
    const soaMatch = { zone: 'example.com', comparisonStatus: 'INCOMPLETE', comparedCount: 1, totalCount: 3 };
    for (const [lang, expected] of [
        ['ja', /権威サーバー全台で比較できません。理由：比較可能な応答は 1\/3 台のみ。/],
        ['en', /could not be compared across all authoritative servers\. Reason: Only 1 of 3 servers returned comparable SOA data\./]
    ]) {
        assert.match(loadPage(lang).context.buildSoaMatchText(soaMatch), expected);
    }
});

test('SOA 比較の不一致と比較不足を要点に反映する', () => {
    const logs = [
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'LAME_DELEGATION_SOA_MISMATCH',
            soaMatch: { comparisonStatus: 'MISMATCH' }
        }
    ];
    assert.match(
        renderVerdict(logs),
        /権威サーバー間で SOA 内容（シリアル番号と TTL を含む）が一致しません/
    );

    logs[1] = {
        status: 'LAME_DELEGATION_SOA_MISMATCH',
        soaMatch: { comparisonStatus: 'MISMATCH_INCOMPLETE' }
    };
    assert.match(
        renderVerdict(logs),
        /SOA 内容（シリアル番号と TTL を含む）が一致せず、一部応答または SOA データが不足/
    );

    logs[1] = {
        status: 'SOA_COMPARISON_INCOMPLETE',
        soaMatch: { comparisonStatus: 'INCOMPLETE' }
    };
    assert.match(
        renderVerdict(logs),
        /権威サーバー間で SOA 内容（シリアル番号と TTL を含む）を比較できませんでした/
    );
});

test('英語表示は切替 URL にドメインを引き継ぎ、概要と詳細を英語で表示する', () => {
    const { context: japaneseContext } = loadPage('ja');
    assert.equal(
        vm.runInNewContext('getLanguageSwitchUrl()', japaneseContext),
        'https://example.test/dns-delegation-check/en/?source=test&domain=example.com'
    );

    const { context, elements } = loadPage('en');
    assert.equal(
        vm.runInNewContext("translateDetail('委任は正常です。', 'SUCCESS')", context),
        'The delegation is correct.'
    );
    assert.equal(
        context.translateDetail('予期しない DNS 応答です (192.0.2.1, qname: example.com, qtype: NS, rcode: SERVFAIL, AA: true)。', 'UNEXPECTED_RESPONSE'),
        'Unexpected DNS response. (192.0.2.1, qname: example.com, qtype: NS, rcode: SERVFAIL, AA: true)'
    );
    assert.equal(
        context.translateDetail('ゾーン頂点探索中のエラー (192.0.2.1, qname: example.com, qtype: NS): TIMEOUT', 'NETWORK_ERROR'),
        'Zone apex discovery error (192.0.2.1, qname: example.com, qtype: NS): TIMEOUT'
    );
    assert.equal(
        context.translateDetail('ゾーン頂点の CNAME 追加確認中のエラー (192.0.2.1, qname: example.com, qtype: CNAME): TIMEOUT', 'NETWORK_ERROR'),
        'Zone apex CNAME follow-up error (192.0.2.1, qname: example.com, qtype: CNAME): TIMEOUT'
    );
    assert.equal(
        context.translateDetail('SOA Owner is incorrect.', 'LAME_DELEGATION_SOA_OWNER_MISMATCH'),
        'The SOA record owner name does not match the zone name.'
    );
    assert.match(
        context.buildSoaMatchText({
            success: true, zone: 'example.com', comparisonStatus: 'MATCH', comparedCount: 2, totalCount: 2,
            owner: 'example.com', ownerMatch: true,
            record: { owner: 'example.com', mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: 42, refresh: 3600, retry: 600, expire: 1209600, minimum: 300, ttl: 1800 }
        }),
        /SOA Owner matches the zone name \(example\.com\).*\nSOA data: Owner=example\.com.*SERIAL=42.*TTL=1800\n✅ SOA data \(including serial numbers and TTLs\) match across 2 authoritative servers/s
    );
    assert.match(
        context.buildSoaMatchText({
            success: false, zone: 'example.com', owner: 'other.example.com',
            failure: { status: 'LAME_DELEGATION_SOA_OWNER_MISMATCH', detail: '' }
        }),
        /SOA Owner mismatch: expected example\.com, received other\.example\.com/
    );
    assert.match(
        context.buildSoaMatchText({
            success: false, zone: 'example.com', owner: 'other.example.com', ownerMatch: false,
            record: { owner: 'other.example.com', mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: 42, refresh: 3600, retry: 600, expire: 1209600, minimum: 300, ttl: 1800 },
            failure: { status: 'LAME_DELEGATION_SOA_OWNER_MISMATCH', detail: '' }
        }),
        /received other\.example\.com\.\nSOA data: Owner=other\.example\.com.*SERIAL=42.*TTL=1800/s
    );
    assert.match(
        loadPage('ja').context.buildSoaMatchText({
            success: false, zone: 'example.com', owner: 'other.example.com',
            failure: { status: 'LAME_DELEGATION_SOA_OWNER_MISMATCH', detail: '' }
        }),
        /SOA Owner が対象ゾーン名と一致しません/
    );
    assert.match(
        context.buildSoaMatchText({
            success: false, zone: 'example.com', comparisonStatus: 'MISMATCH_INCOMPLETE', comparedCount: 2, totalCount: 3, record: null
        }),
        /differ among 2 of 3 comparable authoritative responses.*missing or incomplete for some delegated servers \(2 of 3 complete\)/s
    );
    assert.equal(
        context.buildSoaMatchText({
            success: false, zone: 'example.com', authoritative: false, soaPresent: true, cached: true,
            failure: { status: 'LAME_DELEGATION_NO_AUTHORITY_SOA', detail: '' }
        }),
        '⚠️ Zone example.com did not return its SOA authoritatively (AA: false, SOA: present). (cached)'
    );
    assert.match(
        context.buildNsMatchText({ success: false, parentNs: ['ns1.example.com', 'ns2.example.com'], childNs: ['ns1.example.com'] }),
        /NS names in the parent delegation: \[ns1\.example\.com, ns2\.example\.com\].*NS names in the child response: \[ns1\.example\.com\].*Only at the parent: \[ns2\.example\.com\]/s
    );
    assert.equal(
        context.translateDetail('host.example.com はゾーン頂点ではないため、委任 NS は見つかりませんでした。上位ゾーンを特定できた場合は、その委任状態を確認します。', 'NO_DELEGATION_FOR_QNAME'),
        'host.example.com is not a zone apex, so no delegation NS records were found. If an ancestor zone is identified, its delegation will be checked.'
    );
    for (const [detail, expected] of [
        ['サーバーから応答がありません。', 'The server did not respond.'],
        ['サーバーから応答がありません。(3 回送信)', 'The server did not respond. (3 attempts)'],
        ['サーバーから応答がありません。(キャッシュ再利用)', 'The server did not respond. (cached)'],
        ['サーバーから応答がありません。(3 回送信)(キャッシュ再利用)', 'The server did not respond. (3 attempts) (cached)']
    ]) {
        assert.equal(context.translateDetail(detail, 'LAME_DELEGATION_TIMEOUT'), expected);
        assert.equal(japaneseContext.translateDetail(detail, 'LAME_DELEGATION_TIMEOUT'), detail);
    }
    for (const [detail, expected] of [
        ['UDP での NS 問い合わせがタイムアウトしました。 (UDP 送信: 3 回) (キャッシュした結果を再利用)',
            'The NS query over UDP timed out. (UDP transmissions: 3) (cached result reused)'],
        ['UDP 応答が切り詰められ、TCP に切り替えた NS 問い合わせがタイムアウトしました。 (UDP 送信: 2 回)',
            'The UDP response was truncated; the NS query timed out after switching to TCP. (UDP transmissions: 2)'],
        ['委任は正常です。 UDP での SOA 問い合わせがタイムアウトしました。',
            'The SOA query over UDP timed out.'],
        ['UDP 応答が切り詰められ、TCP に切り替えた SOA 問い合わせがタイムアウトしました。',
            'The UDP response was truncated; the SOA query timed out after switching to TCP.']
    ]) {
        assert.equal(context.translateDetail(detail, 'LAME_DELEGATION_TIMEOUT'), expected);
        assert.equal(japaneseContext.translateDetail(detail, 'LAME_DELEGATION_TIMEOUT'), detail);
    }
    assert.equal(context.buildSoaMatchText({
        failure: { status: 'LAME_DELEGATION_TIMEOUT', detail: 'UDP での SOA 問い合わせがタイムアウトしました。 (UDP 送信: 3 回) (キャッシュした結果を再利用)' }
    }), '⚠️ The SOA query over UDP timed out. (UDP transmissions: 3) (cached result reused)');

    context.buildSummary([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '委任は正常です。' }
    ]);
    const summaryText = getElementText(elements.get('summary-panel'));
    assert.match(summaryText, /Healthy: Delegation is configured correctly/);
    assert.match(summaryText, /DNS delegation summary/);
});

test('親権威サーバーの応答パネルを区分見出し付きで表示する', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    const info = {
        server: '192.0.2.1', serverName: 'ns.example.com', parentZone: 'example.com',
        delegatedZone: 'child.example.com',
        nsRrset: ['ns.child.example.com'],
        records: [
            { name: 'ns.child.example.com', ttl: 3600, class: 'IN', type: 'A', data: '192.0.2.10', classification: 'in-domain' },
            { name: 'ns.sibling.example.com', ttl: 60, type: 'AAAA', data: '2001:db8::1', classification: 'sibling domain' },
            { name: 'ns.example.net', ttl: 60, type: 'A', data: '192.0.2.11', classification: 'unrelated' },
            { name: '<img src=x onerror=alert(1)>', type: 'TXT', data: { value: 'test' }, classification: null }
        ]
    };
    buildDualLogView([], [
        { server: '192.0.2.1', parent: null, status: 'DELEGATED', glueInfo: info },
        { server: '192.0.2.2', parent: null, status: 'DELEGATED', glueInfo: { ...info, server: 'SECOND_SERVER', records: [] } }
    ], target, false, undefined, {
        status: 'MATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [{
            nsNames: ['ns.child.example.com'],
            servers: [
                { server: '192.0.2.1', serverName: 'ns.example.com' },
                { server: '192.0.2.2', serverName: 'ns.example.com' }
            ]
        }],
        missingServers: [],
        unavailableServers: []
    });
    const panels = target.children[0].children;
    assert.deepEqual(panels.map(panel => panel.children[0].textContent),
        ['ゾーン頂点探索ログ', '委任追跡ログ', '親の権威サーバー応答', '子の権威サーバー応答']);
    const body = panels[2].children[1];
    const text = getElementText(body);
    for (const expected of ['ns.example.com (192.0.2.1)', 'child.example.com', '3600', 'IN', 'AAAA',
        '192.0.2.10', '2001:db8::1', 'in-domain', 'sibling domain', 'unrelated', '分類対象外',
        '{"value":"test"}', '親サーバー間の委任先 NS 名', 'ADDITIONAL SECTION のレコード', '権威サーバー', 'ステータス', 'ns.child.example.com']) {
        assert.ok(text.includes(expected), expected);
    }
    assert.ok(text.includes('SECOND_SERVER'));
    const sections = collectElements(body).filter(element => element.className === 'glue-server');
    assert.equal(sections.length, 2);
    assert.match(getElementText(sections[1]), /ADDITIONAL SECTION は空/);
    const table = sections[0].children.find(element => element.className === 'glue-table');
    const unsafeNameCell = table.children[1].children.find(row =>
        row.children[0].textContent === '<img src=x onerror=alert(1)>'
    ).children[0];
    assert.equal(unsafeNameCell.textContent, '<img src=x onerror=alert(1)>');
    assert.equal(unsafeNameCell.innerHTML, '');
});

test('子サーバー間の NS 情報と SOA 情報の比較に、親に登録のない子のみの NS を含めて表示する', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    const soa = serial => ({
        owner: 'example.com', mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial,
        refresh: 3600, retry: 600, expire: 1209600, minimum: 300, ttl: 3600
    });
    const childNsComparison = {
        status: 'MATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [{
            nsNames: ['ns1.example.com', 'ns2.example.com'],
            servers: [
                { server: '192.0.2.1', serverName: 'ns1.example.com' },
                { server: '192.0.2.2', serverName: 'ns2.example.com', childOnly: true }
            ]
        }],
        missingServers: [],
        unavailableServers: [],
        differingNsNames: [],
        childOnlyNs: [{ nsName: 'ns2.example.com', ips: ['192.0.2.2'] }, { nsName: 'ns3.example.com', ips: [] }]
    };
    const childSoaComparison = {
        status: 'MISMATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [
            { record: soa(1), servers: [{ server: '192.0.2.1', serverName: 'ns1.example.com' }] },
            { record: soa(2), servers: [{ server: '192.0.2.2', serverName: 'ns2.example.com', childOnly: true }] }
        ],
        unavailableServers: []
    };

    buildDualLogView([], [], target, false, undefined, null, childNsComparison, childSoaComparison);

    const panel = target.children[0].children[3];
    assert.equal(panel.children[0].textContent, '子の権威サーバー応答');
    const text = getElementText(panel.children[1]);
    for (const expected of ['子サーバー間の NS 情報と SOA 情報の比較', '子サーバー間の権威 NS RRset は一致しました',
        '子のみ', '親の委任になく', 'ns3.example.com: IP アドレスを取得できません',
        '子サーバー間で SOA 内容（シリアル番号と TTL を含む）が一致しません', 'SERIAL=1', 'SERIAL=2']) {
        assert.ok(text.includes(expected), expected);
    }
});

test('親子同居時は親子比較不可を維持し、到達済みサーバーだけの検査結果と限界を日英で表示する', () => {
    const comparison = {
        status: 'NO_RRSET', queriedServerCount: 1, respondingServerCount: 1,
        groups: [], missingServers: [{ server: '192.0.2.1' }], unavailableServers: [],
        reachedServersOnly: true
    };
    const logs = [
        { status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' },
        {
            status: 'COLOCATED_ZONE_INCOMPLETE', server: '192.0.2.1',
            detail: '親子同居の到達済みサーバーで子ゾーンの検査は不完全です。 NS: TIMEOUT; SOA: NOERROR (AA=1)'
        }
    ];
    for (const [lang, unavailable, limit, missing, incomplete] of [
        ['ja', '親子比較不可', '到達済みサーバーのみ', 'ゾーン頂点に必須の NS がありません', '子ゾーン検査が不完全 1 台'],
        ['en', 'Parent-child comparison unavailable', 'reached servers only', 'The required NS record is missing', 'Incomplete child-zone checks on reached servers: 1']
    ]) {
        const { context, elements } = loadPage(lang);
        context.buildSummary(logs, true, null, comparison);
        const summary = getElementText(elements.get('summary-panel'));
        assert.ok(summary.includes(unavailable));
        assert.ok(summary.includes(limit));
        assert.ok(summary.includes(missing));
        assert.ok(summary.includes(incomplete));
        assert.ok(summary.includes('NS: TIMEOUT'));

        const target = createElement();
        context.renderChildComparison(comparison, null, target);
        assert.ok(getElementText(target).includes(lang === 'ja' ? '他にも子サーバーが存在する可能性' : 'other child servers may exist'));
    }
});

test('親子同居の一致・不一致・応答不足は到達済み範囲の結果として日英で表示する', () => {
    for (const [lang, scope, messages] of [
        ['ja', '到達済みサーバーのみ', {
            MATCH: ['一致（2/2 台応答）', '一致しました'],
            MISMATCH: ['不一致', '一致しません'],
            INCOMPLETE: ['比較不完全', '取得できなかった'],
            MISMATCH_INCOMPLETE: ['不一致・一部', '取得できませんでした']
        }],
        ['en', 'reached servers only', {
            MATCH: ['Match (2/2 responded)', 'match across child servers'],
            MISMATCH: ['Mismatch', 'differ across child servers'],
            INCOMPLETE: ['Incomplete', 'unavailable from some'],
            MISMATCH_INCOMPLETE: ['Mismatch; some', 'unavailable from some']
        }]
    ]) {
        for (const status of ['MATCH', 'MISMATCH', 'INCOMPLETE', 'MISMATCH_INCOMPLETE']) {
            const { context, elements } = loadPage(lang);
            const comparison = {
                status, queriedServerCount: 2, respondingServerCount: status === 'INCOMPLETE' ? 1 : 2,
                groups: [{ nsNames: ['ns.example.com'], servers: [] }],
                missingServers: [], unavailableServers: [], differingNsNames: [], reachedServersOnly: true
            };
            const soaComparison = { ...comparison, groups: [] };
            const log = {
                server: '192.0.2.1', parent: null, status: 'COLOCATED_ZONE_CHECK', detail: '',
                childNsInfo: { nsRrset: ['ns.example.com'], comparisonStatus: status, reachedServersOnly: true },
                soaMatch: {
                    success: status === 'MATCH', zone: 'example.com', record: { serial: 1 },
                    comparisonStatus: status, comparedCount: comparison.respondingServerCount,
                    totalCount: 2, reachedServersOnly: true
                }
            };
            context.buildSummary([{ status: 'ZONE_APEX_FOUND', qname: 'example.com' }, log], true, null, comparison);
            const summary = getElementText(elements.get('summary-panel'));
            assert.ok(summary.includes(messages[status][0]), `${lang} ${status} summary`);
            assert.ok(summary.includes(scope), `${lang} ${status} summary scope`);
            if (status === 'MATCH') assert.ok(!summary.includes(lang === 'ja' ? '比較不完全' : 'Incomplete'));

            const panel = createElement();
            context.renderChildComparison(comparison, soaComparison, panel);
            const panelText = getElementText(panel);
            assert.ok(panelText.includes(messages[status][1]), `${lang} ${status} panel`);
            assert.ok(panelText.includes(scope), `${lang} ${status} panel scope`);

            const tree = createElement();
            context.renderLogTree([log], tree, false, comparison);
            const treeText = getElementText(tree);
            assert.ok(treeText.includes(scope), `${lang} ${status} log scope`);
            assert.ok(context.buildSoaMatchText(log.soaMatch).includes(
                lang === 'ja' ? '比較対象は到達済みサーバーのみ' : 'Comparison covers reached servers only'
            ));
        }
    }
});

test('親子同居で検出した IP 形式 NS は親子比較を仮定せず診断に表示する', () => {
    for (const [lang, expected] of [['ja', 'RFC 違反: IP アドレス形式の NS 名'], ['en', 'RFC violation: NS name in IP address format']]) {
        const { context } = loadPage(lang);
        const target = createElement();
        context.buildDualLogView([], [
            { server: '192.0.2.50', parent: null, status: 'LAME_DELEGATION_INVALID_NS_NAME', detail: 'x', childOnly: false }
        ], target);
        const text = getElementText(target);
        assert.ok(text.includes(expected));
        assert.ok(!text.includes(lang === 'ja' ? '子のみが保持する NS 情報' : 'NS information held only by the child'));
        const elements = collectElements(target);
        const link = elements.find(element => element.className === 'log-detail-link');
        assert.ok(link);
        assert.ok(elements.some(element => `#${element.id}` === link.href));
    }
});

test('委任追跡ログでは、子のみが保持する NS のサーバーを専用の見出しの下にまとめる', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    renderLogTree([
        { server: '192.0.2.1', serverName: 'ns.parent.example', parent: null, status: 'DELEGATED' },
        { server: '192.0.2.10', parent: '192.0.2.1', status: 'SUCCESS' },
        { server: '192.0.2.20', serverName: 'ns3.example.com', parent: null, status: 'SUCCESS', childOnly: true },
        { server: 'ns4.example.com', parent: null, status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS', childOnly: true }
    ], target);

    const rootList = target.children[0].children[0];
    assert.equal(rootList.children.length, 2);
    const groupItem = rootList.children[1];
    assert.match(getElementText(groupItem.children[0]), /子のみが保持する NS 情報/);
    assert.doesNotMatch(getElementText(groupItem.children[0]), /192\.0\.2\.20/);
    const groupedText = getElementText(groupItem.children[1]);
    assert.match(groupedText, /192\.0\.2\.20/);
    assert.match(groupedText, /ns4\.example\.com/);
    assert.doesNotMatch(getElementText(rootList.children[0]), /子のみが保持する NS 情報/);
});

test('IP アドレス形式の NS 名を RFC 違反として、子の権威サーバーと同列に表示する', () => {
    for (const [lang, expected] of [
        ['ja', ['RFC 違反: IP アドレス形式の NS 名']],
        ['en', ['RFC violation: NS name in IP address format']]
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        context.buildDualLogView([], [
            { server: '192.0.2.20', parent: null, status: 'SUCCESS', childOnly: true },
            { server: '192.0.2.50', parent: null, status: 'LAME_DELEGATION_INVALID_NS_NAME', detail: 'x', childOnly: true }
        ], target);
        const elements = collectElements(target);
        const trace = elements.find(element => element.id === 'panel-trace');
        const rootList = trace.children[1].children[0].children[0];
        assert.equal(rootList.children.length, 1);
        const rows = rootList.children[0].children[1].children;
        assert.equal(rows.length, 2);
        const text = getElementText(rows[1]);
        for (const item of expected) assert.ok(text.includes(item), item);
        assert.ok(collectElements(rows[1]).some(element => String(element.className).includes('LAME-bg') ||
            String(element.className).includes('LAME-border')));
        const link = collectElements(rows[1]).find(element => element.className === 'log-detail-link');
        const detail = getElementText(elements.find(element => `#${element.id}` === link.href));
        assert.match(detail, lang === 'ja' ? /比較にも含めていません.*ホスト名に置き換えて/ : /server comparison.*replace it with a host name/);
    }
});

test('子サーバーへ問い合わせていない場合は、子サーバー間の比較ができないことを示す', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([], [], target);
    assert.match(getElementText(target.children[0].children[3].children[1]), /子の権威サーバーへ問い合わせていない/);
});

test('グルー情報は名前を最優先、内容を次の優先度で自然順にソートし、元の応答を変更しない', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    const records = [
        { name: 'ns10.example.com', type: 'A', data: '192.0.2.1' },
        { name: 'NS2.Example.COM.', type: 'A', data: '192.0.2.10' },
        { name: 'ns1.example.com', type: 'AAAA', data: '2001:db8::10' },
        { name: 'ns2.example.com', type: 'A', data: '192.0.2.2' },
        { name: 'ns1.example.com', type: 'AAAA', data: '2001:db8::2' },
        { name: 'ns2.example.com.', type: 'A', data: '192.0.2.2', ttl: 60 },
        { name: 'txt.example.com', type: 'TXT', data: { value: 'b' } },
        { name: 'txt.example.com', type: 'TXT', data: { value: 'a' } }
    ];
    const original = structuredClone(records);
    renderGlueInfo([], target, false, [], [{ server: '192.0.2.1', parentZone: 'com', records }]);
    const section = collectElements(target).find(element => element.className === 'glue-server');
    const table = section.children.find(element => element.className === 'glue-table');
    const rows = table.children[1].children;
    assert.deepEqual(rows.map(row => [row.children[0].textContent, row.children[4].textContent]), [
        ['ns1.example.com', '2001:db8::2'],
        ['ns1.example.com', '2001:db8::10'],
        ['ns2.example.com', '192.0.2.2'],
        ['ns2.example.com.', '192.0.2.2'],
        ['NS2.Example.COM.', '192.0.2.10'],
        ['ns10.example.com', '192.0.2.1'],
        ['txt.example.com', '{"value":"a"}'],
        ['txt.example.com', '{"value":"b"}']
    ]);
    assert.deepEqual(records, original);
});

test('親権威サーバー別の委任 NS RRset と不一致グループを表示する', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    const infos = [
        {
            server: '192.0.2.1', serverName: 'ns1.parent.example',
            parentZone: 'example', delegatedZone: 'child.example',
            nsRrset: ['ns1.child.example', 'ns2.child.example'], records: []
        },
        {
            server: '192.0.2.2', serverName: 'ns2.parent.example',
            parentZone: 'example', delegatedZone: 'child.example',
            nsRrset: ['ns1.child.example', 'ns3.child.example'], records: []
        }
    ];
    const comparison = {
        status: 'MISMATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [
            {
                nsNames: ['ns1.child.example', 'ns2.child.example'],
                servers: [{ server: '192.0.2.1', serverName: 'ns1.parent.example' }]
            },
            {
                nsNames: ['ns1.child.example', 'ns3.child.example'],
                servers: [{ server: '192.0.2.2', serverName: 'ns2.parent.example' }]
            }
        ],
        missingServers: [],
        unavailableServers: []
    };

    renderGlueInfo([], target, false, [], infos, comparison);

    const text = getElementText(target);
    assert.match(text, /委任 NS RRset が一致しません/);
    // 比較表ではサーバー名と IP アドレスを別のセルに表示し、RRset ごとに行をまとめる
    const comparisonTable = collectElements(target).find(element => element.className === 'glue-table comparison-table');
    const rows = comparisonTable.children[1].children;
    assert.equal(rows.length, 2);
    assert.deepEqual(rows[0].children.slice(2).map(cell => cell.children[0].textContent),
        ['ns1.parent.example', '192.0.2.1', '応答あり']);
    assert.deepEqual(rows[1].children.slice(2).map(cell => cell.children[0].textContent),
        ['ns2.parent.example', '192.0.2.2', '応答あり']);
    assert.deepEqual(rows[0].children[1].children.map(div => div.textContent), ['ns1.child.example', 'ns2.child.example']);
    assert.deepEqual(rows[1].children[1].children.map(div => div.textContent), ['ns1.child.example', 'ns3.child.example']);
    // 内容が同一の親サーバーは 1 つの表にまとめ、RRset は比較結果にだけ表示する
    const sections = collectElements(target).filter(element => element.className === 'glue-server');
    assert.equal(sections.length, 1);
    assert.match(getElementText(sections[0]), /ns1\.parent\.example \(192\.0\.2\.1\), ns2\.parent\.example \(192\.0\.2\.2\)/);
    assert.ok(!getElementText(sections[0]).includes('委任 NS RRset:'));
});

test('委任 NS RRset がない親サーバーごとに対象ゾーンと欠落内容を表示する', () => {
    const infos = [
        {
            server: '192.0.2.1', serverName: 'ns1.parent.example',
            delegatedZone: 'child.example', nsRrset: [], records: []
        },
        {
            server: '192.0.2.2', serverName: 'ns2.parent.example',
            delegatedZone: 'child.example', nsRrset: [], records: []
        }
    ];
    const comparison = {
        status: 'NO_RRSET',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [],
        missingServers: infos.map(({ server, serverName }) => ({ server, serverName })),
        unavailableServers: []
    };
    const japaneseTarget = createElement();
    loadPageWithSearch().renderGlueInfo([], japaneseTarget, false, [], infos, comparison);
    const japaneseRows = collectElements(japaneseTarget).filter(element => element.className === 'row-warn');
    assert.equal(japaneseRows.length, 2);
    assert.match(getElementText(japaneseRows[0]), /ns1\.parent\.example.*192\.0\.2\.1.*対象ゾーン child\.example の委任 NS RRset なし/s);
    assert.match(getElementText(japaneseRows[1]), /ns2\.parent\.example.*192\.0\.2\.2.*対象ゾーン child\.example の委任 NS RRset なし/s);

    const { context: english } = loadPage('en');
    const englishTarget = createElement();
    english.renderGlueInfo([], englishTarget, false, [], infos, comparison);
    const englishRows = collectElements(englishTarget).filter(element => element.className === 'row-warn');
    assert.equal(englishRows.length, 2);
    assert.match(getElementText(englishRows[0]), /ns1\.parent\.example.*192\.0\.2\.1.*No delegation NS RRset for child\.example/s);
    assert.match(getElementText(englishRows[1]), /ns2\.parent\.example.*192\.0\.2\.2.*No delegation NS RRset for child\.example/s);
});

test('子サーバーの NS と SOA を表で表示し、応答のないサーバーはステータス付きで 1 行ずつ示す', () => {
    const { renderChildComparison } = loadPage('ja').context;
    const target = createElement();
    const soa = { owner: 'example.com', mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: 7, ttl: 3600 };
    const ok1 = { server: '192.0.2.1', serverName: 'ns1.example.com' };
    const ok2 = { server: '192.0.2.2', serverName: 'ns2.example.com', childOnly: true };
    const bad = { server: '192.0.2.3', serverName: 'ns3.example.com', error: 'UNEXPECTED_RESPONSE' };
    const unresolved = { server: 'ns4.example.com', childOnly: true, error: 'LAME_DELEGATION_NO_NS_IP_ADDRESS' };
    renderChildComparison({
        status: 'INCOMPLETE', queriedServerCount: 4, respondingServerCount: 2,
        groups: [{ nsNames: ['ns1.example.com', 'ns2.example.com'], servers: [ok1, ok2] }],
        missingServers: [], unavailableServers: [bad, unresolved], differingNsNames: [], childOnlyNs: []
    }, {
        status: 'INCOMPLETE', queriedServerCount: 4, respondingServerCount: 2,
        groups: [{ record: soa, servers: [ok1, ok2] }], unavailableServers: [bad, unresolved]
    }, target);

    const tables = collectElements(target).filter(element => element.className === 'glue-table comparison-table');
    assert.equal(tables.length, 2);
    for (const table of tables) {
        const rows = table.children[1].children;
        assert.equal(rows.length, 4);
        // グループ共通の列 (RRset 番号と内容) は、そのグループのサーバー行数にまたがる
        assert.equal(rows[0].children[0].rowSpan, 2);
        assert.equal(rows[0].children[1].rowSpan, 2);
        assert.equal(rows[1].children.length, 4);
        assert.match(getElementText(rows[1]), /ns2\.example\.com.*192\.0\.2\.2.*はい/s);
        // 子のみのサーバーの列だけが色付き (グループ共通の列は対象外)
        assert.ok(rows[1].children.every(cell => cell.className === 'child-only'));
        assert.ok(rows[0].children.every(cell => cell.className !== 'child-only'));
        assert.equal(rows[2].className, 'row-warn');
        assert.match(getElementText(rows[2]), /ns3\.example\.com.*192\.0\.2\.3.*いいえ.*UNEXPECTED_RESPONSE/s);
        // IP アドレスを取得できない子のみの NS は、NS 名をサーバー列に、IP アドレス列は空欄にする
        const unresolvedCells = rows[3].children.slice(2).map(cell => cell.children[0].textContent);
        assert.deepEqual(unresolvedCells, ['ns4.example.com', '-', 'はい', 'LAME_DELEGATION_NO_NS_IP_ADDRESS']);
    }
    assert.match(getElementText(tables[1]), /SERIAL=7/);

    const incompleteTarget = createElement();
    renderChildComparison(null, {
        status: 'INCOMPLETE', queriedServerCount: 1, respondingServerCount: 1,
        groups: [{ record: { ...soa, refresh: null }, complete: false, servers: [ok1] }], unavailableServers: []
    }, incompleteTarget);
    const incompleteRow = collectElements(incompleteTarget).find(element => element.className === 'row-warn');
    assert.match(getElementText(incompleteRow), /SOA 不完全/);
});

test('空の ADDITIONAL と取得不能を区別し、後続サーバーのレコードも表示する', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    renderGlueInfo([
        { glueInfo: { server: '192.0.2.1', parentZone: 'com', records: [] } },
        { glueInfo: { server: 'SECOND_SERVER', parentZone: 'com', records: [{ type: 'A', data: '192.0.2.99' }] } }
    ], target);
    assert.match(getElementText(target), /ADDITIONAL SECTION は空です（OPT レコードを除く）/);
    assert.ok(getElementText(target).includes('SECOND_SERVER'));
    assert.ok(getElementText(target).includes('192.0.2.99'));
    const unavailable = createElement();
    renderGlueInfo([], unavailable);
    assert.match(getElementText(unavailable), /応答を取得できない/);
    assert.ok(!getElementText(unavailable).includes('空です'));
    const colocated = createElement();
    renderGlueInfo([], colocated, true);
    assert.match(getElementText(colocated), /親子ゾーンが同じ権威サーバー/);
});

test('API のサーバー別グルー情報を優先し、通信失敗を空と誤表示しない', async () => {
    const infos = [
        { server: 'FIRST', parentZone: 'com', records: [] },
        { server: '2001:db8::2', serverName: 'ns2.com', parentZone: 'com', records: null, error: 'TIMEOUT', detail: 'test error' },
        { server: 'THIRD', parentZone: 'com', records: [{ name: 'ns.example.net', type: 'A', data: '192.0.2.99', classification: 'unrelated' }] }
    ];
    const { domainInput, resultContainer, startTrace } = loadPageWithSearch('', async () => ({
        json: async () => ({
            success: true,
            zoneApexLog: [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }],
            traceLog: [{ server: 'OLD_SERVER', parent: null, status: 'DELEGATED', glueInfo: { server: 'OLD_SERVER', records: [] } }],
            parentGlueInfos: infos
        })
    }));
    domainInput.value = 'example.com';
    await startTrace();
    const body = resultContainer.children[0].children[2].children[1];
    const sections = collectElements(body).filter(element => element.className === 'glue-server');
    assert.equal(sections.length, 3);
    assert.match(getElementText(sections[0]), /FIRST[\s\S]*空です/);
    assert.match(getElementText(sections[1]), /ns2\.com \(2001:db8::2\)[\s\S]*TIMEOUT - test error/);
    assert.ok(!getElementText(sections[1]).includes('空です'));
    assert.match(getElementText(sections[2]), /THIRD[\s\S]*192\.0\.2\.99[\s\S]*unrelated/);
    assert.ok(!getElementText(body).includes('OLD_SERVER'));
    assert.ok(!getElementText(body).includes('最初に取得'));
});

test('NS 名前解決失敗で追跡できなくても探索中に取得した親のグルー情報を表示する', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    renderGlueInfo([], target, false, [
        { glueInfo: { server: 'OLD_SERVER', parentZone: '.', records: [] } },
        { glueInfo: { server: '192.0.2.1', parentZone: 'com', records: [] } },
        { status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS' }
    ]);
    assert.match(getElementText(target), /192\.0\.2\.1/);
    assert.ok(!getElementText(target).includes('OLD_SERVER'));
    assert.match(getElementText(target), /ADDITIONAL SECTION は空/);
});

test('domain クエリがあると自動で解析を開始する', async () => {
    let fetchCalled = false;
    let fetchResolved;
    const fetchPromise = new Promise(resolve => {
        fetchResolved = resolve;
    });

    loadPageWithSearch('?domain=example.com', async (url, options) => {
        fetchCalled = true;
        assert.equal(url, './api/trace');
        assert.equal(JSON.parse(options.body).domain, 'example.com');
        fetchResolved();
        return {
            json: async () => ({
                success: true,
                zoneApexLog: [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }],
                traceLog: [{ status: 'SUCCESS', detail: '委任は正常です。' }]
            })
        };
    });

    await fetchPromise;
    assert.equal(fetchCalled, true);
});

test('不正な domain クエリは通知し、保存済みドメインを検査しない', async () => {
    let fetchCalled = false;
    const { domainInput, alerts } = loadPageWithSearch('?domain=invalid%20name', async () => {
        fetchCalled = true;
        return { json: async () => ({ success: true, zoneApexLog: [], traceLog: [] }) };
    }, 'saved.example.com');

    assert.equal(domainInput.value, 'invalid name');
    assert.equal(alerts.length, 1);
    assert.equal(fetchCalled, false);
});

test('domain クエリがなければ localStorage のドメインを復元し、解析時に保存する', async () => {
    const { domainInput, startTrace, localStorageValues } = loadPageWithSearch('', async () => ({
        json: async () => ({ success: true, zoneApexLog: [], traceLog: [{ status: 'SUCCESS' }] })
    }), ' Saved.Example.COM. ');

    assert.equal(domainInput.value, 'saved.example.com');
    domainInput.value = ' New.Example.COM. ';
    await startTrace();

    assert.equal(domainInput.value, 'new.example.com');
    assert.equal(localStorageValues.get('dns-delegation-check-domain'), 'new.example.com');
});

test('domain クエリは localStorage より優先される', async () => {
    let requestDomain;
    const { domainInput, localStorageValues } = loadPageWithSearch('?domain=query.example.com', async (_url, options) => {
        requestDomain = JSON.parse(options.body).domain;
        return {
            json: async () => ({ success: true, zoneApexLog: [], traceLog: [{ status: 'SUCCESS' }] })
        };
    }, 'saved.example.com');

    assert.equal(domainInput.value, 'query.example.com');
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.equal(requestDomain, 'query.example.com');
    assert.equal(localStorageValues.get('dns-delegation-check-domain'), 'query.example.com');
});

// 画面はサーバーが返す日本語の注記で不採用を判定するため、注記はサーバーの関数で作る
const referralNsRecords = ['ns1.example.com', 'ns.sibling.com', 'ns.example.net']
    .map(data => ({ type: 'NS', name: 'example.com', data }));
const inDomainGlue = { type: 'A', name: 'ns1.example.com', data: '192.0.2.1' };
const siblingGlue = { type: 'A', name: 'ns.sibling.com', data: '192.0.2.2' };
const unrelatedAddress = { type: 'A', name: 'ns.example.net', data: '192.0.2.3' };
const referralNote = additionals => summarizeRfc9471Referral(referralNsRecords, additionals, '', 'com');

test('IP アドレス採用の詳細は親の応答に集約し、委任ログから移動できる', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([], [
        {
            server: '192.0.2.1', parent: null, status: 'DELEGATED',
            detail: 'AUTHORITY SECTION に NS レコード。',
            rfc9471: 'UDP 応答は TC=0 でした。',
            fallbackAddressNotes: ['ns.example.net: [192.0.2.2]']
        },
        {
            server: '192.0.2.3', parent: null, status: 'DELEGATED',
            detail: 'AUTHORITY SECTION に NS レコード。',
            rfc9471: referralNote([unrelatedAddress]),
            fallbackAddressNotes: []
        }
    ], target);

    const elements = collectElements(target);
    const referralDetails = elements.find(element => element.id === 'parent-referral-trace-0');
    assert.ok(referralDetails);
    assert.match(getElementText(referralDetails), /NS 名の名前解決に失敗したため、親の ADDITIONAL SECTION から採用: ns\.example\.net: \[192\.0\.2\.2\]/);
    assert.match(getElementText(elements.find(element => element.id === 'parent-referral-trace-1')), /RFC 9471 \/ RFC 9499 確認結果/);
    assert.match(getElementText(elements.find(element => element.id === 'parent-referral-trace-1')), /偽装された IP アドレスを使わせる攻撃/);
    assert.ok(elements.some(element => element.className === 'log-detail-link' && element.href === '#parent-referral-trace-0'));
    assert.ok(elements.filter(element => element.className === 'check-body')
        .every(element => !getElementText(element).includes('ADDITIONAL SECTION')));
    const { context: english } = loadPage('en');
    assert.match(english.translateRfc9471(referralNote([unrelatedAddress])), /To prevent attacks using forged addresses/);
});

test('サーバーの注記が sibling glue や unrelated のアドレスを採用しなかったことを示すときは、警告として開く', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    renderLogTree([[inDomainGlue], [inDomainGlue, siblingGlue], [inDomainGlue, unrelatedAddress]]
        .map((additionals, index) => ({
            server: `192.0.2.${10 + index}`, parent: null, status: 'DELEGATED',
            detail: 'AUTHORITY SECTION に NS レコード。', rfc9471: referralNote(additionals)
        })), target);

    const chips = collectElements(target).filter(element => element.className === 'check-chip note-info');
    assert.deepEqual(chips.map(chip => [chip.open === true, getElementText(chip.children[1]).trim().replace(/\n/g, ' ')]), [
        [false, '委任応答のアドレス採用を確認しました。 委任応答の詳細'],
        [true, '委任応答のアドレスを採用しませんでした。 委任応答の詳細'],
        [true, '委任応答のアドレスを採用しませんでした。 委任応答の詳細']
    ]);
});

test('委任追跡ログは子NS RRsetの比較結果のみ示し、RRset一覧は専用パネルに表示する', () => {
    const comparison = {
        status: 'MISMATCH',
        queriedServerCount: 2,
        respondingServerCount: 2,
        groups: [
            {
                nsNames: ['ns1.example.com', 'ns2.example.com'],
                servers: [{ server: '192.0.2.10', serverName: 'ns1.example.com' }]
            },
            {
                nsNames: ['ns1.example.com', 'ns3.example.com'],
                servers: [{ server: '192.0.2.11', serverName: 'ns2.example.com' }]
            }
        ],
        missingServers: [],
        unavailableServers: [],
        differingNsNames: ['ns2.example.com', 'ns3.example.com'],
        invalidNsNames: [],
        childOnlyNs: []
    };
    const cases = [
        {
            lang: 'ja',
            label: '子の権威 NS RRset',
            summary: /子サーバー間で権威 NS RRset が一致しません/,
            differences: /サーバー間で異なる NS 名/,
            emptyRrset: /子サーバーの応答に権威 NS RRset がありませんでした/
        },
        {
            lang: 'en',
            label: 'Child authoritative NS RRset',
            summary: /Authoritative NS RRsets differ across child servers/,
            differences: /NS names that differ between servers/,
            emptyRrset: /No authoritative NS RRset was found in the child responses/
        }
    ];

    cases.forEach(({ lang, label, summary, differences, emptyRrset }) => {
        const { context } = loadPage(lang);
        const target = createElement();
        context.buildDualLogView([], [
            {
                server: '192.0.2.10',
                parent: null,
                status: 'SUCCESS',
                childNsInfo: {
                    nsRrset: ['ns1.example.com', 'ns2.example.com'],
                    differingNsNames: comparison.differingNsNames,
                    comparisonStatus: 'MISMATCH'
                }
            },
            {
                server: '192.0.2.11',
                parent: null,
                status: 'SUCCESS',
                childNsInfo: {
                    nsRrset: ['ns1.example.com', 'ns3.example.com'],
                    differingNsNames: comparison.differingNsNames,
                    comparisonStatus: 'MISMATCH'
                }
            }
        ], target, false, undefined, null, comparison, null);

        const chips = collectElements(target).filter(element =>
            element.className === 'check-chip match-fail' && getElementText(element).includes(label));
        assert.equal(chips.length, 2);
        assert.ok(chips.every(chip => chip.open));

        const firstReason = getElementText(chips[0].children[1]);
        assert.match(firstReason, summary);
        for (const value of ['ns2.example.com', 'ns3.example.com']) {
            assert.ok(!firstReason.includes(value), `the log should link to the detailed comparison instead of listing ${value}`);
        }
        assert.ok(!firstReason.includes('192.0.2.10'));
        assert.ok(!firstReason.includes('192.0.2.11'));
        assert.ok(collectElements(chips[0].children[1]).some(element =>
            element.className === 'log-detail-link' && element.href === '#child-ns-soa-comparison'));
        assert.ok(!collectElements(chips[0].children[1]).some(element => element.className.includes('comparison-table')));

        const secondReason = getElementText(chips[1].children[1]);
        assert.match(secondReason, summary);
        assert.ok(!secondReason.includes('ns2.example.com'));
        assert.ok(!secondReason.includes('ns3.example.com'));
        assert.ok(!secondReason.includes('192.0.2.10'));
        assert.ok(!secondReason.includes('192.0.2.11'));
        assert.ok(!collectElements(chips[1].children[1]).some(element => element.className.includes('comparison-table')));

        const childPanelText = getElementText(target.children[0].children[3].children[1]);
        assert.match(childPanelText, differences);
        assert.ok(collectElements(target.children[0].children[3])
            .some(element => element.className === 'glue-table comparison-table'));
        for (const value of ['ns1.example.com', 'ns2.example.com', 'ns3.example.com', '192.0.2.10', '192.0.2.11']) {
            assert.ok(childPanelText.includes(value), `the authoritative NS RRset panel should include ${value}`);
        }

        const emptyTarget = createElement();
        context.renderLogTree([{
            server: '192.0.2.12',
            parent: null,
            status: 'SUCCESS',
            childNsInfo: {
                nsRrset: [],
                differingNsNames: [],
                comparisonStatus: 'NO_RRSET'
            }
        }], emptyTarget, false, {
            status: 'NO_RRSET',
            queriedServerCount: 1,
            respondingServerCount: 1,
            groups: [],
            missingServers: [{ server: '192.0.2.12', serverName: 'ns3.example.com' }],
            unavailableServers: [],
            differingNsNames: [],
            invalidNsNames: [],
            childOnlyNs: []
        });
        const emptyChip = collectElements(emptyTarget).find(element =>
            element.className === 'check-chip match-fail' && getElementText(element).includes(label));
        assert.ok(emptyChip.open);
        const emptyReason = getElementText(emptyChip.children[1]);
        assert.match(emptyReason, emptyRrset);
        assert.ok(!emptyReason.includes(lang === 'en' ? '(none)' : '(なし)'));
    });
});

test('ログツリーは親子関係を保ち、入力ログを変更しない', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    const logs = [
        { id: 'root', server: 'parent', parent: null, status: 'ROOT' },
        { id: 'latest-parent', server: 'parent', parent: null, status: 'LATEST_PARENT' },
        { server: 'fallback-child', parent: 'parent', status: 'FALLBACK_CHILD' },
        { id: 'explicit-child', server: 'explicit-child', parent: null, parentLogId: 'root', status: 'EXPLICIT_CHILD' },
        { server: 'orphan', parent: 'missing-parent', status: 'ORPHAN' }
    ];
    const originalLogs = structuredClone(logs);

    renderLogTree(logs, target);

    const rootList = target.children[0].children[0];
    const getStatus = listItem => listItem.children[0].children[0].children[1].textContent;
    const rootItems = rootList.children;
    assert.deepEqual(rootItems.map(getStatus), ['ROOT', 'LATEST_PARENT', 'ORPHAN']);
    assert.deepEqual(rootItems[0].children[1].children.map(getStatus), ['EXPLICIT_CHILD']);
    assert.deepEqual(rootItems[1].children[1].children.map(getStatus), ['FALLBACK_CHILD']);
    assert.deepEqual(logs, originalLogs);
});

test('ゾーン頂点の追加 CNAME 照会ログは NS 照会と同じ階層に表示する', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    renderLogTree([
        { id: 'referral', server: 'ns.com', parent: null, status: 'FOLLOW_DELEGATION' },
        { id: 'ns-timeout', server: 'ns.example.com', parentLogId: 'referral', status: 'NETWORK_ERROR', detail: 'qtype: NS: TIMEOUT' },
        { id: 'apex', server: 'ns.example.com', parentLogId: 'referral', status: 'ZONE_APEX_FOUND' },
        { server: '9.9.9.9', parent: null, parentLogId: 'referral', status: 'NETWORK_ERROR', detail: 'qtype: CNAME: TIMEOUT' }
    ], target, true);

    const rootItems = target.children[0].children[0].children;
    const getStatus = item => item.children[0].children[0].children[1].textContent;
    assert.deepEqual(rootItems.map(getStatus), ['FOLLOW_DELEGATION']);
    const children = rootItems[0].children[1].children;
    assert.deepEqual(children.map(getStatus), ['NETWORK_ERROR', 'ZONE_APEX_FOUND', 'NETWORK_ERROR']);
    assert.equal(children[1].children.length, 1);
});

test('委任追跡ログに空の権威 NS 応答と確認済み SOA を日英で表示する', () => {
    for (const [lang, nsDetail, soaChip] of [
        ['ja', /権威応答 \(AA=1\) がありましたが、Answer セクションは空でした/, /✅ SOA の権威応答（AA フラグ）/],
        ['en', /received an authoritative response \(AA=1\), but the Answer section was empty/, /✅ Authoritative SOA response \(AA flag\)/]
    ]) {
        const { renderLogTree } = loadPage(lang).context;
        const target = createElement();
        renderLogTree([{
            server: 'ns1.example.com',
            status: 'LAME_DELEGATION_NO_APEX_NS',
            detail: '対象ゾーンの NS 問い合わせには権威応答 (AA=1) がありましたが、Answer セクションは空でした。',
            soaMatch: { success: true, zone: 'example.com' }
        }], target);
        const text = getElementText(target);
        assert.match(text, nsDetail);
        assert.match(text, soaChip);
    }
});

test('委任追跡の予期しない応答とエラーを異常色で表示する', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    renderLogTree([
        { server: 'ns1.example', parent: null, status: 'UNEXPECTED_RESPONSE' },
        { server: 'ns2.example', parent: null, status: 'NETWORK_ERROR' },
        { server: 'ns3.example', parent: null, status: 'ZONE_APEX_LOOKUP_TIMEOUT' },
        { server: 'ns4.example', parent: null, status: 'QUERY_LIMIT_EXCEEDED' }
    ], target);

    const elements = [];
    function visit(element) {
        elements.push(element);
        element.children.forEach(visit);
    }
    visit(target);

    assert.equal(elements.filter(element => element.className === 'server-status ERROR-bg status-badge').length, 4);
    assert.equal(elements.filter(element => element.className === 'server-row ERROR-border is-root').length, 4);
});

test('ゾーン頂点探索の警告は黄色で、打ち切りや委任追跡のエラーは異常色で表示する', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([
        { id: 'root', server: 'ns1', parent: null, status: 'NETWORK_ERROR' },
        { server: 'ns2', parentLogId: 'root', status: 'UNEXPECTED_RESPONSE' },
        { server: 'ns3', parent: null, status: 'ZONE_APEX_LOOKUP_TIMEOUT' },
        { server: 'ns4', parent: null, status: 'QUERY_LIMIT_EXCEEDED' },
        { server: 'ns7', parent: null, status: 'NO_DELEGATION_FOR_QNAME' }
    ], [
        { server: 'ns5', parent: null, status: 'NETWORK_ERROR' },
        { server: 'ns6', parent: null, status: 'UNEXPECTED_RESPONSE' }
    ], target);

    const wrapper = target.children[0];
    const collect = (element, result = []) => {
        result.push(element);
        element.children.forEach(child => collect(child, result));
        return result;
    };
    const zoneElements = collect(wrapper.children[0]);
    const traceElements = collect(wrapper.children[1]);
    const warnings = zoneElements.filter(element => element.className === 'server-status WARNING-bg status-badge');
    assert.deepEqual(warnings.map(element => element.textContent), ['NETWORK_ERROR', 'UNEXPECTED_RESPONSE']);
    assert.ok(zoneElements.some(element => element.className === 'server-status DELEGATED-bg status-badge' && element.textContent === 'NO_DELEGATION_FOR_QNAME'));
    assert.ok(zoneElements.some(element => element.className === 'server-row WARNING-border is-root'));
    assert.ok(zoneElements.some(element => element.className === 'server-row WARNING-border '));
    assert.equal(zoneElements.filter(element => element.className === 'server-status ERROR-bg status-badge').length, 2);
    assert.equal(traceElements.filter(element => element.className === 'server-status ERROR-bg status-badge').length, 2);
});

test('verdictがゾーン頂点探索と委任追跡の結果を概要表示する', () => {
    assert.equal(renderVerdict([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '取得済みの回答です。' },
        { status: 'QUERY_LIMIT_EXCEEDED', detail: '送信数の上限です。' }
    ]), '⚠️  要確認: DNS メッセージ送信数が上限に達したため、検査結果は不完全です');

    assert.equal(renderVerdict([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '委任は正常です。' }
    ]), '✅  正常: 正しく委任されています');

    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'SUCCESS', detail: '委任は正常です。' },
        { status: 'UNEXPECTED_RESPONSE', detail: 'SERVFAIL が返されました。' }
    ]);
    assert.equal(summaryPanel.children[0].className, 'summary-verdict warning');
    assert.equal(summaryPanel.children[0].textContent, '⚠️  要確認: 予期しない DNS 応答があり、委任状態を確実に確認できませんでした');
    assert.equal(summaryPanel.children[2].children.at(-1).className, 'summary-item warning');

    assert.equal(renderVerdict([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'LAME_DELEGATION_NO_AUTHORITY_NS', detail: '委任情報が欠落しています。' }
    ]), '⚠️  異常検出: 委任の検査で問題が見つかりました。詳細は下のログを確認してください');

    assert.equal(renderVerdict([
        { status: 'CNAME_FOUND', detail: '入力名は CNAME です。' }
    ]), '⚠️  検査対象外: 入力名は CNAME (別名) なので、ゾーン名を指定してください');

    assert.equal(renderVerdict([
        { status: 'DELEGATED_CNAME_FOUND', detail: '委任先で入力名の CNAME (example.com -> alias.example.net) を検出しました。' }
    ]), '⚠️  要確認: 入力名への委任がある一方、委任先が CNAME を返しました。ゾーン設定または委任先の応答を確認してください');

    assert.equal(renderVerdict([
        { status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS', detail: '委任先 NS の IP アドレスを取得できず、ゾーン頂点を確認できません。' }
    ]), '⚠️  要確認: ゾーン頂点を確定できませんでした');

    assert.equal(renderVerdict([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'NETWORK_ERROR', detail: '通信エラーです。' }
    ]), '⚠️  要確認: 通信エラーが発生したため、委任状態を確実に確認できませんでした');

    assert.equal(renderVerdict([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'COLOCATED_DELEGATION', detail: '親子同居です。' }
    ], true), '⚠️  親子比較不可: 親子ゾーンを同じ権威サーバーが提供しているため、親の委任 NS を取得できませんでした');
});

test('ゾーン頂点探索中の通信エラーは追跡に成功しても要確認とし、通信エラー件数に含める', () => {
    const { buildDualLogView, summaryPanel } = loadPageWithSearch();
    const target = createElement();
    const zoneApexLog = [
        { server: 'ns1', parent: null, status: 'NETWORK_ERROR', detail: 'ゾーン頂点探索中のエラー: TIMEOUT' },
        { server: 'ns2', parent: null, status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }
    ];
    const traceLog = [{ server: 'ns2', parent: null, status: 'SUCCESS', detail: '委任は正常です。' }];
    buildDualLogView(zoneApexLog, traceLog, target);

    assert.equal(summaryPanel.children[0].className, 'summary-verdict warning');
    assert.equal(summaryPanel.children[0].textContent, '⚠️  要確認: 通信エラーが発生したため、委任状態を確実に確認できませんでした');
    const completenessItem = summaryPanel.children[2].children.find(item => item.children[0].textContent === '調査に影響した要因');
    assert.equal(completenessItem.className, 'summary-item warning');
    assert.equal(completenessItem.children[1].textContent, '通信エラー 1 件');
});

test('ゾーン頂点を特定できない通信エラーを日英の概要に表示する', () => {
    const logs = [{ status: 'NETWORK_ERROR', detail: 'ゾーン頂点探索中のエラー: TIMEOUT' }];
    assert.equal(renderVerdict(logs), '⚠️  要確認: 通信エラーが発生したため、委任状態を確実に確認できませんでした');

    const { context, elements } = loadPage('en');
    context.buildSummary(logs);
    const verdict = elements.get('summary-panel').children[0];
    assert.equal(verdict.className, 'summary-verdict warning');
    assert.equal(verdict.textContent, '⚠️ Review needed: A network error prevented reliable delegation checks.');
});
function collectElements(element, result = []) {
    result.push(element);
    element.children.forEach(child => collectElements(child, result));
    return result;
}

test('サーバーごとの検査結果はチップで表示し、子 NS RRset は比較結果だけを示す', () => {
    const { renderLogTree } = loadPageWithSearch();
    const target = createElement();
    const childNsInfo = { nsRrset: ['ns1.example.com'], differingNsNames: [], comparisonStatus: 'MATCH' };
    renderLogTree([
        {
            server: '192.0.2.1', parent: null, status: 'SUCCESS',
            nsMatch: { success: true, parentNs: ['ns1.example.com'], childNs: ['ns1.example.com'] },
            glueMatches: [{ success: false, nsName: 'ns1.example.com', parentIps: ['192.0.2.1'], childIps: ['192.0.2.9'] }],
            soaMatch: { success: true, zone: 'example.com', record: { serial: 42 }, comparisonStatus: 'MATCH', comparedCount: 1, totalCount: 1 },
            childNsInfo
        },
        { server: '192.0.2.2', parent: null, status: 'SUCCESS', childNsInfo }
    ], target);

    const chips = collectElements(target).filter(element => element.className.startsWith('check-chip'));
    const byText = text => chips.find(chip => getElementText(chip.children[0] || chip).startsWith(text));
    assert.equal(byText('✅ 親子間の NS 名の照合').className, 'check-chip static match-success');
    const glueChip = byText('⚠️ Glue と子の A/AAAA の照合 ns1.example.com');
    assert.equal(glueChip.open, true);
    assert.equal(getElementText(glueChip.children[1]).trim().replace(/\n/g, ' '),
        '親の Glue と子から取得した IP アドレスが一致しません。 サーバー詳細 IP アドレス概要');
    assert.ok(glueChip.children[1].children.some(element => element.href === '#parent-address-comparison'));
    assert.ok(byText('✅ SOA の権威応答（AA フラグ） シリアル番号 42'));
    const childNsChips = chips.filter(chip => getElementText(chip).includes('子の権威 NS RRset'));
    assert.equal(childNsChips.length, 2);
    assert.ok(childNsChips.every(chip => chip.className === 'check-chip static match-success'));
    assert.ok(childNsChips.every(chip => !getElementText(chip).includes('ns1.example.com')));
    assert.match(getElementText(childNsChips[1]), /上と同一/);
});

test('親子間の NS 名の不一致は件数だけをログに示し、詳細パネルへリンクする', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([], [{
        server: '192.0.2.1',
        parent: '192.0.2.10',
        status: 'LAME_DELEGATION_NOT_MATCH',
        nsMatch: {
            success: false,
            cached: true,
            parentNs: ['ns1.example.com', 'ns2.example.com'],
            childNs: ['ns1.example.com', 'ns3.example.com']
        }
    }], target);

    const elements = collectElements(target);
    const chip = elements.find(element =>
        element.className === 'check-chip match-fail' && getElementText(element).includes('親子間の NS 名の照合'));
    const reason = getElementText(chip.children[1]);
    assert.match(reason, /親のみ: 1, 子のみ: 1/);
    assert.doesNotMatch(reason, /ns[123]\.example\.com/);
    const link = collectElements(chip).find(element => element.textContent === 'NS 名の差分');
    const child = elements.find(element => element.id === 'panel-child-response');
    const detail = getElementText(collectElements(child).find(element => `#${element.id}` === link.href));
    assert.match(detail, /委任元: 192\.0\.2\.10/);
    assert.match(detail, /親のみ: \[ns2\.example\.com\]/);
    assert.match(detail, /子のみ: \[ns3\.example\.com\]/);
    assert.match(detail, /キャッシュ再利用/);
    assert.ok(elements.some(element => element.className === 'log-detail-link' && element.href === '#parent-ns-comparison'));
    assert.ok(elements.some(element => element.className === 'log-detail-link' && element.href === '#child-ns-soa-comparison'));
    assert.ok(elements.some(element => element.id === 'parent-ns-comparison'));
    assert.ok(elements.some(element => element.id === 'child-ns-soa-comparison'));
});

test('SOA の権威応答の詳細には Owner の一致とキャッシュ再利用を残し、未取得を成功扱いしない', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([], [{
        server: '192.0.2.2', parent: '192.0.2.1', status: 'SUCCESS',
        soaMatch: {
            zone: 'example.com', owner: 'example.com', ownerMatch: true, cached: true,
            success: true, record: { owner: 'example.com', serial: 42 }, comparisonStatus: 'SINGLE_SERVER'
        }
    }, {
        server: 'ns.missing.example', childOnly: true, parent: null, status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS',
        soaMatch: { success: false, zone: 'example.com', record: null, comparisonStatus: 'INCOMPLETE' }
    }], target);
    const elements = collectElements(target);
    assert.ok(elements.some(element => element.href === '#child-server-diagnostic-0'));
    const child = elements.find(element => element.id === 'panel-child-response');
    const text = getElementText(child);
    assert.match(text, /SOA 権威応答を確認しました .*キャッシュ再利用/);
    assert.match(text, /SOA Owner が対象ゾーン名と一致します \(example\.com\)/);
    assert.equal(text.match(/SOA 権威応答を確認しました/g).length, 1);
});

test('対象外の SOA Owner を子サーバーごとの SOA 失敗詳細に表示する', () => {
    for (const [lang, expected] of [
        ['ja', /対象ゾーン child\.example\.com の SOA が AA=1 で返りませんでした.*\n⚠️ AA=1 の応答の Authority セクションに、対象ゾーン以外の SOA が含まれていました: example\.com。/],
        ['en', /Zone child\.example\.com did not return its SOA authoritatively.*\n⚠️ The AA=1 response contained SOA records for other zones in the Authority section: example\.com\./]
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        context.renderChildServerDiagnostics([{
            server: '192.0.2.2', parent: '192.0.2.1', status: 'LAME_DELEGATION_NO_APEX_NS',
            soaMatch: {
                zone: 'child.example.com', authoritative: true, soaPresent: false,
                otherAuthoritySoaOwners: ['example.com'],
                failure: { status: 'LAME_DELEGATION_NO_AUTHORITY_SOA', detail: '' }
            }
        }], target);
        const detail = collectElements(target).find(element => element.id === 'child-server-diagnostic-0');
        assert.match(getElementText(detail), expected);
    }
});

test('子サーバーごとの検査詳細は比較項目ごとに外枠を付ける', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([], [{
        server: 'ns1.example.com', parent: '192.0.2.1',
        tcpCheck: { success: false, error: 'timeout' }
    }], target);
    const details = collectElements(target).find(element => element.id === 'child-server-diagnostic-0');
    const items = details.children.filter(element => element.className === 'comparison-detail-item');

    assert.equal(items.length, 1);
    assert.match(items[0].textContent, /timeout/);
});

test('3段階目以降の NS 不一致と成功した SOA 応答は各サーバーの詳細へリンクする', () => {
    for (const [lang, nsLabel, soaLabel, nsLink, serverLink, parentOnly, childOnly] of [
        ['ja', '親子間の NS 名の照合', 'SOA の権威応答', 'NS 名の差分', 'サーバー詳細', '親のみ', '子のみ'],
        ['en', 'Parent-child NS name comparison', 'Authoritative SOA response', 'NS differences', 'Server details', 'Only at the parent', 'Only at the child']
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        const soa = {
            owner: 'deep.example.com', mname: 'ns.deep.example.com', rname: 'hostmaster.deep.example.com',
            serial: 12345, refresh: 3600, retry: 600, expire: 86400, minimum: 300, ttl: 7200
        };
        const traceLog = [
            { server: '192.0.2.1', parent: null, status: 'DELEGATED' },
            { server: '192.0.2.2', parent: '192.0.2.1', status: 'DELEGATED' },
            {
                server: '192.0.2.3', parent: '192.0.2.2', status: 'LAME_DELEGATION_NOT_MATCH',
                nsMatch: { success: false, parentNs: ['ns.parent.example.com'], childNs: ['ns.deep.example.com'] },
                soaMatch: {
                    success: true, zone: soa.owner, owner: soa.owner, ownerMatch: true,
                    record: soa, comparisonStatus: 'SINGLE_SERVER', comparedCount: 1, totalCount: 1
                }
            }
        ];
        const childNsComparison = {
            status: 'SINGLE_SERVER', queriedServerCount: 1, respondingServerCount: 1,
            groups: [{ nsNames: ['ns.child.example.com'], servers: [{ server: '192.0.2.2' }] }],
            missingServers: [], unavailableServers: [], differingNsNames: [], childOnlyNs: [], invalidNsNames: []
        };
        const childSoaComparison = {
            status: 'SINGLE_SERVER', queriedServerCount: 1, respondingServerCount: 1,
            groups: [{ record: { ...soa, owner: 'example.com', serial: 42 }, servers: [{ server: '192.0.2.2' }] }],
            unavailableServers: []
        };
        context.buildDualLogView([], traceLog, target, false, undefined, undefined, childNsComparison, childSoaComparison);

        const elements = collectElements(target);
        const trace = elements.find(element => element.id === 'panel-trace');
        const serverBlock = collectElements(trace).find(element =>
            element.className === 'server-item-block' &&
            element.children[0]?.children.some(child => child.className === 'server-ip' && child.textContent === '192.0.2.3'));
        assert.ok(serverBlock);
        const chips = collectElements(serverBlock).filter(element => element.className.startsWith('check-chip'));
        const nsChip = chips.find(chip => getElementText(chip).includes(nsLabel));
        const soaChip = chips.find(chip => getElementText(chip).includes(soaLabel));
        assert.ok(nsChip);
        assert.ok(soaChip);
        const nsDetailLink = collectElements(nsChip).find(element => element.textContent === nsLink);
        const soaDetailLink = collectElements(soaChip).find(element => element.textContent === serverLink);
        assert.equal(nsDetailLink?.href, '#child-server-diagnostic-2');
        assert.equal(soaDetailLink?.href, '#child-server-diagnostic-2');

        const childPanel = elements.find(element => element.id === 'panel-child-response');
        const detail = collectElements(childPanel).find(element => element.id === nsDetailLink.href.slice(1));
        assert.ok(detail);
        const text = getElementText(detail);
        assert.ok(text.includes(`${parentOnly}: [ns.parent.example.com]`));
        assert.ok(text.includes(`${childOnly}: [ns.deep.example.com]`));
        for (const field of ['Owner=deep.example.com', 'MNAME=ns.deep.example.com',
            'RNAME=hostmaster.deep.example.com', 'SERIAL=12345', 'REFRESH=3600', 'RETRY=600',
            'EXPIRE=86400', 'MINIMUM=300', 'TTL=7200']) {
            assert.ok(text.includes(field), field);
        }
    }
});

test('親の権威サーバー応答に NS 名ごとの親子照合表を表示し、生の応答は折りたたむ', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    const records = [
        { name: 'NS1.Example.com', type: 'A', data: '192.0.2.1', classification: 'in-domain' },
        { name: 'ns2.example.com', type: 'A', data: '192.0.2.2', classification: 'in-domain' }
    ];
    const infos = [
        { server: 'P1', parentZone: 'com', delegatedZone: 'example.com', nsRrset: ['ns1.example.com', 'ns2.example.com'], records },
        { server: 'P2', parentZone: 'com', delegatedZone: 'example.com', nsRrset: ['ns1.example.com', 'ns2.example.com'], records: records.slice(0, 1) }
    ];
    const comparison = {
        status: 'MATCH', queriedServerCount: 2, respondingServerCount: 2,
        groups: [{ nsNames: ['ns1.example.com', 'ns2.example.com'], servers: [{ server: 'P1' }, { server: 'P2' }] }],
        missingServers: [], unavailableServers: []
    };
    const traceLog = [
        { server: 'C1', glueMatches: [{ success: true, nsName: 'ns1.example.com', parentIps: ['192.0.2.1'], childIps: ['192.0.2.1'] }] },
        { server: 'C2', glueMatches: [{ success: false, nsName: 'ns2.example.com', parentIps: ['192.0.2.2'], childIps: ['192.0.2.20'] }] }
    ];
    renderGlueInfo(traceLog, target, false, [], infos, comparison);

    const table = collectElements(target).find(element => element.className === 'glue-table' &&
        getElementText(element).includes('取得した IP アドレス'));
    const headers = table.children[0].children[0].children;
    assert.equal(headers[1].textContent, 'この NS 名を返した親サーバー数');
    assert.equal(headers[3].textContent, '取得した IP アドレス');
    assert.match(getElementText(target), /親の Glue と取得した IP アドレスの照合結果/);
    assert.match(getElementText(target), /親の応答にある A\/AAAA レコードに含まれる IP アドレス/);
    const rows = table.children[1].children.map(row => row.children.map(cell => getElementText(cell).trim().replace(/\s*\n\s*/g, ' ')));
    assert.deepEqual(rows, [
        ['ns1.example.com', '2/2 台', '192.0.2.1 (in-domain)', '192.0.2.1', '✅ Glue と一致'],
        ['ns2.example.com', '2/2 台', '192.0.2.2 (in-domain) ⚠️ 1/2 台', '192.0.2.20', '⚠️ Glue と不一致']
    ]);
    const raw = collectElements(target).find(element => element.className === 'log-collapsible');
    assert.ok(!raw.open);
    assert.ok(getElementText(raw).includes('サーバー別の応答（生データ）'));
});

test('英語の Glue チップでは照合対象、概要では IP アドレス未取得を示す', () => {
    const { context, elements } = loadPage('en');
    const target = createElement();
    context.renderLogTree([{
        server: '192.0.2.1', parent: null, status: 'SUCCESS',
        glueMatches: [{ success: true, nsName: 'ns.example.com' }]
    }], target);
    assert.match(getElementText(target), /Glue vs\. child A\/AAAA ns\.example\.com/);

    context.buildSummary([{ status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS' }]);
    assert.match(getElementText(elements.get('summary-panel')), /Name server IP address unavailable: 1/);
});

test('概要は調査に影響した要因を 1 行にまとめ、所見と親子 NS・Glue の照合結果を表示する', () => {
    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { server: '192.0.2.1', status: 'NETWORK_ERROR', detail: 'エラー: TIMEOUT' },
        { server: '192.0.2.2', status: 'LAME_DELEGATION_NOT_MATCH', detail: '不一致です。', nsMatch: { success: false }, glueMatches: [{ success: true }] },
        { server: '192.0.2.3', status: 'SUCCESS', nsMatch: { success: true }, glueMatches: [{ success: true }] }
    ]);

    const items = summaryPanel.children[2].children;
    const valueOf = label => items.find(item => item.children[0].textContent === label).children[1].textContent;
    assert.equal(valueOf('親子間の NS 名の照合'), '不一致（1/2 台）');
    assert.equal(valueOf('委任先 NS の IP アドレス（Glue・名前解決）'), '未確認');
    assert.equal(valueOf('調査に影響した要因'), '通信エラー 1 件');
    assert.ok(!items.some(item => item.children[0].textContent === '予期しない DNS 応答'));
    const findings = getElementText(summaryPanel.children[4]);
    assert.match(findings, /NETWORK_ERROR[\s\S]*192\.0\.2\.1: エラー: TIMEOUT/);
    assert.match(findings, /LAME_DELEGATION_NOT_MATCH[\s\S]*192\.0\.2\.2: 不一致です。/);
});

test('NS と SOA の委任先タイムアウトを調査に影響した要因に含める', () => {
    for (const [lang, label, expected] of [
        ['ja', '調査に影響した要因', '委任先への問い合わせタイムアウト 2 件'],
        ['en', 'Factors that limited the check', 'Delegation query timeouts: 2']
    ]) {
        const { context, elements } = loadPage(lang);
        context.buildSummary([
            { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
            { status: 'LAME_DELEGATION_TIMEOUT' },
            { status: 'SUCCESS', soaMatch: { failure: { status: 'LAME_DELEGATION_TIMEOUT' } } }
        ]);
        const items = elements.get('summary-panel').children[2].children;
        const item = items.find(element => element.children[0].textContent === label);
        assert.equal(item.children[1].textContent, expected);
        assert.equal(item.className, 'summary-item warning');
    }
});

test('ゾーン頂点探索ログは問題がなければ折りたたみ、問題があれば開く', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const render = zoneApexLog => {
        const target = createElement();
        buildDualLogView(zoneApexLog, [], target);
        return collectElements(target.children[0].children[0]).find(element => element.className === 'log-collapsible');
    };
    const healthy = render([{ server: 'ns1', parent: null, status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }]);
    assert.ok(!healthy.open);
    assert.equal(healthy.children[0].textContent, 'ゾーン頂点: example.com (ログ 1 件)');
    const problem = render([
        { server: 'ns1', parent: null, status: 'NETWORK_ERROR' },
        { server: 'ns2', parent: null, status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }
    ]);
    assert.equal(problem.open, true);
});

test('入力名がゾーン頂点でないだけなら、警告数に数えず探索ログを閉じたままにする', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([
        { server: 'ns1', parent: null, status: 'NO_DELEGATION_FOR_QNAME', qname: 'www.example.com' },
        { server: 'ns1', parent: null, status: 'ZONE_APEX_FOUND', qname: 'example.com', detail: 'ゾーン頂点を確定: example.com。' }
    ], [], target);
    const [zoneDetails, serverDetails] = collectElements(target.children[0].children[0])
        .filter(element => element.className.startsWith('log-collapsible'));
    assert.equal(zoneDetails.children[0].textContent, 'ゾーン頂点: example.com (ログ 2 件)');
    assert.ok(!zoneDetails.open);
    assert.ok(!serverDetails.open);
    assert.ok(!zoneDetails.children.some(element => element.className === 'zone-apex-path' && collectElements(element)
        .some(step => step.className.includes('problem'))));
});

test('親子照合表は glue を採用せず名前解決した NS 名の解決結果も表示する', () => {
    const { renderGlueInfo } = loadPageWithSearch();
    const target = createElement();
    const info = {
        server: 'P1', parentZone: 'org', delegatedZone: 'example.org',
        nsRrset: ['a.example.net', 'b.example.net', 'ns.sibling.org', 'ns.same.org', 'ns.dead.org'],
        records: [
            { name: 'ns.sibling.org', type: 'A', data: '192.0.2.1', classification: 'sibling domain' },
            { name: 'ns.same.org', type: 'A', data: '192.0.2.2', classification: 'sibling domain' }
        ]
    };
    renderGlueInfo([{
        server: 'P1', status: 'DELEGATED',
        nsAddressResolutions: [
            { nsName: 'a.example.net', resolvedIps: ['192.0.2.10', '2001:db8::10'] },
            { nsName: 'b.example.net', resolvedIps: null },
            { nsName: 'ns.sibling.org', resolvedIps: ['192.0.2.99'] },
            { nsName: 'ns.same.org', resolvedIps: ['192.0.2.2'] },
            { nsName: 'ns.dead.org', resolvedIps: [] }
        ]
    }], target, false, [], [info]);

    const table = collectElements(target).find(element => element.className === 'glue-table' &&
        getElementText(element).includes('取得した IP アドレス'));
    const rows = table.children[1].children.map(row => row.children.map(cell => getElementText(cell).trim().replace(/\s*\n\s*/g, ' ')));
    const byName = Object.fromEntries(rows.map(row => [row[0], row]));
    assert.deepEqual(byName['a.example.net'].slice(3), ['192.0.2.10 2001:db8::10', '✅ 名前解決で取得']);
    assert.deepEqual(byName['b.example.net'].slice(3), ['-', '名前解決未実施']);
    assert.deepEqual(byName['ns.sibling.org'].slice(3), ['192.0.2.99', '⚠️ Glue と不一致']);
    assert.deepEqual(byName['ns.same.org'].slice(3), ['192.0.2.2', '✅ Glue と一致']);
    assert.deepEqual(byName['ns.dead.org'].slice(3), ['取得できません', '⚠️ IP アドレスを取得できず']);
});

test('親の Glue がない場合は名前解決の結果に応じた表示にする', () => {
    for (const [lang, expected] of [
        ['ja', ['なし（名前解決済み）', 'なし（名前解決失敗）', 'なし（名前解決未実施）', 'なし']],
        ['en', ['None (resolved by name)', 'None (name resolution failed)', 'None (name resolution not attempted)', 'None']]
    ]) {
        const { context } = loadPage(lang);
        const infos = [{ nsRrset: ['a.example.net', 'b.example.net', 'c.example.net', 'd.example.net'], records: [] }];
        const traceLog = [{ nsAddressResolutions: [
            { nsName: 'a.example.net', resolvedIps: ['192.0.2.1'] },
            { nsName: 'b.example.net', resolvedIps: [] },
            { nsName: 'c.example.net', resolvedIps: null }
        ] }];
        const rows = context.buildNsAddressRows(infos, traceLog, null);
        const target = createElement();
        context.renderParentChildComparison(rows, target);
        const table = target.children.find(element => element.className === 'glue-table');
        assert.deepEqual(table.children[1].children.map(row => row.children[2].textContent), expected);
    }
});

test('ゾーン頂点探索の NS 名前解決の原因を日英で区別して表示する', () => {
    const failures = [
        { nsName: 'absent.example.net', resolvedIps: [], status: 'NXDOMAIN' },
        { nsName: 'nodata.example.net', resolvedIps: [], status: 'NODATA' },
        { nsName: 'failed.example.net', resolvedIps: [], status: 'FAILED' }
    ];
    const aliases = [{
        nsName: 'alias.example.net', resolvedIps: ['192.0.2.1'], status: 'CNAME', canonicalName: 'target.example.net'
    }];
    const resolutions = [...failures, ...aliases];
    const infos = [{ delegatedZone: 'example.com', nsRrset: resolutions.map(result => result.nsName), records: [] }];
    for (const [lang, nodata, failed, aliasReason] of [
        ['ja', /A・AAAA レコードなし（権威 NODATA）/, /NS 名の解決に失敗/, /NS レコードには別名を指定できません/],
        ['en', /No A or AAAA records \(authoritative NODATA\)/, /Could not resolve the NS name/, /NS records must not point to aliases/]
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        context.renderGlueInfo([], target, false, [{ glueInfo: infos[0], nsAddressResolutions: resolutions }], infos);
        const text = getElementText(target);
        assert.match(text, lang === 'ja'
            ? /NXDOMAIN（NS 名が DNS 上で存在しないとの応答）/
            : /NXDOMAIN \(NS name reported nonexistent in DNS\)/);
        assert.match(text, nodata);
        assert.match(text, failed);
        assert.match(text, /CNAME → target\.example\.net \(192\.0\.2\.1\)/);
        assert.match(text, aliasReason);
    }
});

test('探索ログの NS 名前解決は NS 名・委任元・原因を親の応答詳細に表示する', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    const log = {
        server: '192.0.2.1',
        serverName: 'a.root',
        parent: null,
        status: 'FOLLOW_DELEGATION',
        qname: 'example.com',
        nsAddressResolutions: [
            {
                nsName: 'ns.alias.example.net',
                status: 'CNAME',
                canonicalName: 'target.example.net',
                resolvedIps: ['192.0.2.10'],
                referralServer: '192.0.2.1'
            },
            {
                nsName: 'ns.missing.net',
                status: 'NXDOMAIN',
                nxdomainZone: 'net',
                resolvedIps: [],
                referralServer: '192.0.2.1'
            }
        ]
    };
    buildDualLogView([log], [], target);

    const elements = collectElements(target);
    const titleIndex = elements.findIndex(element => element.id === 'parent-ns-resolution-details');
    assert.ok(titleIndex >= 0);
    assert.equal(elements[titleIndex + 1].className, 'glue-note');
    assert.match(elements[titleIndex + 1].textContent, /利用できる in-domain Glue がない場合/);
    assert.match(elements[titleIndex + 1].textContent, /委任先ゾーン内にない NS 名/);
    assert.match(elements[titleIndex + 1].textContent, /問い合わせ上限で実施できない場合/);

    const chip = elements.find(element =>
        element.className === 'check-chip match-fail' && getElementText(element).includes('NS 名前解決'));
    assert.ok(collectElements(chip.children[1]).some(element =>
        element.className === 'log-detail-link' && element.href === '#parent-ns-resolution-zone-0'));
    const details = elements.find(element => element.id === 'parent-ns-resolution-zone-0');
    assert.ok(details);
    const detailText = getElementText(details);
    assert.match(detailText, /ns\.alias\.example\.net/);
    assert.match(detailText, /ns\.missing\.net/);
    assert.match(detailText, /委任元: 192\.0\.2\.1/);
    assert.match(detailText, /CNAME → target\.example\.net/);
    assert.match(detailText, /NXDOMAIN/);
});

test('委任追跡の途中の NS 名前解決も該当する親応答詳細へリンクする', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    const traceLog = [
        {
            server: '192.0.2.1',
            serverName: 'a.root',
            parent: null,
            status: 'FOLLOW_DELEGATION',
            qname: 'example.com',
            nsAddressResolutions: [{
                nsName: 'ns.alias.example.net',
                status: 'CNAME',
                canonicalName: 'target.example.net',
                resolvedIps: ['192.0.2.10'],
                referralServer: '192.0.2.1'
            }]
        },
        {
            server: '192.0.2.20',
            serverName: 'a.gtld',
            parent: '192.0.2.1',
            status: 'FOLLOW_DELEGATION',
            qname: 'example.com',
            nsAddressResolutions: [{
                nsName: 'ns.final.example.com',
                status: 'RESOLVED',
                resolvedIps: ['192.0.2.30'],
                referralServer: '192.0.2.20'
            }]
        }
    ];
    buildDualLogView([], traceLog, target);

    const elements = collectElements(target);
    const chip = elements.find(element =>
        element.className === 'check-chip match-fail' && getElementText(element).includes('NS 名前解決'));
    assert.ok(chip);
    assert.ok(collectElements(chip.children[1]).some(element =>
        element.className === 'log-detail-link' &&
        element.href === '#parent-ns-resolution-trace-0'));
    const details = elements.find(element => element.id === 'parent-ns-resolution-trace-0');
    assert.ok(details);
    assert.match(getElementText(details), /ns\.alias\.example\.net/);
    assert.match(getElementText(details), /委任元: 192\.0\.2\.1/);
    assert.match(getElementText(details), /CNAME → target\.example\.net/);
    assert.doesNotMatch(getElementText(details), /ns\.final\.example\.com/);
});

test('別名の参照先の IP アドレスを取得できない場合も参照先の名前と区別する', () => {
    const { context } = loadPage('ja');
    assert.equal(context.nsAliasDetail({ canonicalName: 'target.example.net', resolvedIps: [] }),
        'CNAME → target.example.net (別名の参照先の IP アドレス未取得)。NS レコードには別名を指定できません。');
});

test('循環経路とアドレス取得の成否を日英で表示し、照合結果と区別する', () => {
    const nsName = 'ns.a.test';
    const circularDependencies = [[{ zone: 'a.test', nsName: 'ns.b.test' }, { zone: 'b.test', nsName }]];
    for (const [lang, path, failed, succeeded, count] of [
        ['ja', /a\.test への到達に ns\.b\.test の解決が必要 → b\.test への到達に ns\.a\.test の解決が必要/,
            /IP アドレスは取得できませんでした/, /IP アドレスは取得できました/, /循環依存 1 件/],
        ['en', /a\.test requires ns\.b\.test → b\.test requires ns\.a\.test/,
            /no address was obtained/, /an address was still obtained/, /Circular dependency \(1\)/]
    ]) {
        const { context } = loadPage(lang);
        for (const [resolvedIps, outcome] of [[[], failed], [['192.0.2.1'], succeeded]]) {
            const resolution = { nsName, circularDependencies, resolvedIps, status: resolvedIps.length ? 'RESOLVED' : 'FAILED' };
            assert.match(context.nsResolutionDetail(resolution), outcome);
            const infos = [{ delegatedZone: 'target.test', nsRrset: [nsName], records: [] }];
            const rows = context.buildNsAddressRows(infos, [], null, [{
                glueInfo: { delegatedZone: 'test' }, nsAddressResolutions: [resolution]
            }]);
            assert.equal(rows[0].status, 'NONE');
            const target = createElement();
            context.renderParentChildComparison(rows, target);
            assert.match(getElementText(target), path);
            assert.match(getElementText(target), outcome);
            const summary = context.summarizeNsAddressRows(rows);
            assert.match(summary.text, count);
            assert.equal(summary.tone, 'warning');
        }
    }
});

test('追跡で採用した Glue を探索中のアドレスで照合せず、診断と不採用 Glue の照合は残す', () => {
    const { context } = loadPage('ja');
    const zone = 'example.com';
    const nsName = 'ns.example.com';
    const sibling = 'ns.example.net';
    const unrelated = 'ns.example.org';
    const address = '192.0.2.1';
    const infos = [{
        delegatedZone: zone, nsRrset: [nsName, sibling, unrelated],
        records: [[nsName, 'in-domain'], [sibling, 'sibling domain'], [unrelated, 'unrelated']]
            .map(([name, classification]) => ({ name, classification, type: 'A', data: address }))
    }];
    const traceLog = [
        { status: 'DELEGATED', delegatedZone: zone, adoptedGlueNsNames: [nsName] },
        { status: 'LAME_DELEGATION_TIMEOUT' }
    ];
    const zoneApexLog = [{
        glueInfo: { delegatedZone: zone },
        nsAddressResolutions: [
            { nsName, status: 'CNAME', canonicalName: 'target.example.net', resolvedIps: [address],
                circularDependencies: [[{ zone: 'example.net', nsName }]] },
            { nsName: sibling, status: 'RESOLVED', resolvedIps: [address] },
            { nsName: unrelated, status: 'RESOLVED', resolvedIps: ['192.0.2.2'] }
        ]
    }];
    const rows = context.buildNsAddressRows(infos, traceLog, null, zoneApexLog);
    assert.equal(rows[0].status, 'NOT_COMPARED');
    assert.deepEqual([...rows[0].ips], []);
    assert.match(rows[0].aliasDetail, /CNAME → target\.example\.net/);
    assert.match(rows[0].cycleDetail, /循環依存を検出/);
    assert.equal(rows[1].status, 'MATCH');
    assert.equal(rows[2].status, 'MISMATCH');
});

test('途中の委任で解決したアドレスは対象ゾーンの Glue と照合せず CNAME の警告だけ残す', () => {
    const nsName = 'alias.example.net';
    const { context } = loadPage('ja');
    const infos = [{
        delegatedZone: 'example.com', nsRrset: [nsName],
        records: [{ name: nsName, type: 'A', data: '192.0.2.1' }]
    }];
    const traceLog = [{ status: 'LAME_DELEGATION_TIMEOUT' }];
    const zoneApexLog = [{
        glueInfo: { delegatedZone: 'com' },
        nsAddressResolutions: [{ nsName, status: 'CNAME', canonicalName: 'target.example.net', resolvedIps: ['192.0.2.1'] }]
    }];
    const [row] = context.buildNsAddressRows(infos, traceLog, null, zoneApexLog);
    assert.equal(row.status, 'NOT_COMPARED');
    assert.deepEqual([...row.ips], []);
    const target = createElement();
    context.renderGlueInfo(traceLog, target, false, zoneApexLog, infos);
    const table = target.children.find(element => element.className === 'glue-table');
    assert.match(getElementText(table), /未照合[\s\S]*CNAME → target\.example\.net/);
    assert.match(context.summarizeNsAddressRows([row]).text, /未照合 1 件、CNAME 1 件/);

    const [withoutGlue] = context.buildNsAddressRows([{ ...infos[0], records: [] }], traceLog, null, zoneApexLog);
    assert.equal(withoutGlue.status, 'NONE');
    assert.deepEqual(
        { ...context.summarizeNsAddressRows([withoutGlue]) },
        { text: 'NS 名 1 件: CNAME 1 件', tone: 'warning' }
    );
});

test('別の親サーバーで Glue を採用しても CNAME の警告を保持する', () => {
    const nsName = 'alias.example.net';
    const { context } = loadPage('ja');
    const infos = [{ nsRrset: [nsName], records: [{ name: nsName, type: 'A', data: '192.0.2.1' }] }];
    const [row] = context.buildNsAddressRows(infos, [
        { glueMatches: [{ nsName, status: 'MATCH', success: true, childIps: ['192.0.2.1'] }] },
        { nsAddressResolutions: [{ nsName, status: 'CNAME', canonicalName: 'target.example.net', resolvedIps: ['192.0.2.2'] }] }
    ]);
    assert.equal(row.status, 'MATCH');
    assert.deepEqual([...row.ips], ['192.0.2.1']);
    const target = createElement();
    context.renderParentChildComparison([row], target);
    assert.match(getElementText(target), /CNAME → target\.example\.net \(192\.0\.2\.2\)/);
    const summary = context.summarizeNsAddressRows([row]);
    assert.match(summary.text, /CNAME 1 件/);
    assert.equal(summary.tone, 'warning');
});

test('名前解決の未実施を失敗と区別し、後から得た結果を優先する', () => {
    for (const [lang, label, summary] of [
        ['ja', '名前解決未実施', 'NS 名 2 件: 名前解決未実施 2 件'],
        ['en', 'Name resolution not attempted', '2 NS names: Name resolution not attempted (2)']
    ]) {
        const { context } = loadPage(lang);
        const infos = [{
            nsRrset: ['a.example.net', 'b.example.net'],
            records: [{ name: 'b.example.net', type: 'A', data: '192.0.2.1' }]
        }];
        const skipped = { status: 'DELEGATED', nsAddressResolutions: [
            { nsName: 'a.example.net', resolvedIps: null },
            { nsName: 'b.example.net', resolvedIps: null }
        ] };
        const rows = context.buildNsAddressRows(infos, [skipped], null);
        assert.deepEqual(Array.from(rows, row => row.status), ['SKIPPED', 'SKIPPED']);
        assert.equal(context.nsAddressStatusLabel(rows[0].status), label);
        assert.equal(context.summarizeNsAddressRows(rows).text, summary);
        assert.equal(context.summarizeNsAddressRows(rows).tone, 'info');

        const attempted = { status: 'DELEGATED', nsAddressResolutions: [
            { nsName: 'a.example.net', resolvedIps: [] },
            { nsName: 'b.example.net', resolvedIps: ['192.0.2.1'] }
        ] };
        for (const logs of [[skipped, attempted], [attempted, skipped]]) {
            const results = context.buildNsAddressRows(infos, logs, null);
            assert.deepEqual(Array.from(results, row => row.status), ['UNRESOLVED', 'MATCH']);
        }
    }
});

test('概要の NS アドレス項目は親子照合表の判定と同じ結果から集計する', () => {
    const { buildDualLogView, summaryPanel } = loadPageWithSearch();
    const target = createElement();
    const info = {
        server: 'P1', parentZone: 'org', delegatedZone: 'example.org',
        nsRrset: ['a.example.net', 'ns.sibling.org', 'ns.glue.example.org', 'ns.dead.org'],
        records: [
            { name: 'ns.sibling.org', type: 'A', data: '192.0.2.1', classification: 'sibling domain' },
            { name: 'ns.glue.example.org', type: 'A', data: '192.0.2.5', classification: 'in-domain' }
        ]
    };
    const traceLog = [
        {
            server: 'P1', parent: null, status: 'DELEGATED',
            nsAddressResolutions: [
                { nsName: 'a.example.net', resolvedIps: ['192.0.2.10'] },
                { nsName: 'ns.sibling.org', resolvedIps: ['192.0.2.1'] },
                { nsName: 'ns.dead.org', resolvedIps: [] }
            ]
        },
        {
            server: '192.0.2.5', parent: 'P1', status: 'SUCCESS',
            glueMatches: [{ success: true, nsName: 'ns.glue.example.org', parentIps: ['192.0.2.5'], childIps: ['192.0.2.5'] }]
        }
    ];
    buildDualLogView([{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.org。' }], traceLog, target, false, [info]);

    const item = summaryPanel.children[2].children.find(element => element.children[0].textContent === '委任先 NS の IP アドレス（Glue・名前解決）');
    assert.equal(item.children[1].textContent, 'NS 名 4 件: Glue と一致 2 件、名前解決で取得 1 件、IP アドレスを取得できず 1 件');
    assert.equal(item.className, 'summary-item warning');

    const table = collectElements(target).find(element => element.className === 'glue-table' && getElementText(element).includes('取得した IP アドレス'));
    const results = table.children[1].children.map(row => getElementText(row.children[4]).trim());
    assert.equal(results.filter(text => text.includes('Glue と一致')).length, 2);
    assert.equal(results.filter(text => text.includes('名前解決で取得')).length, 1);
    assert.equal(results.filter(text => text.includes('IP アドレスを取得できず')).length, 1);
});

test('NS アドレス項目は Glue と解決結果の不一致を警告にし、Glue がなくても解決できていれば成功にする', () => {
    const { buildNsAddressRows, summarizeNsAddressRows } = loadPageWithSearch();
    const record = (name, data) => ({ name, type: 'A', data, classification: 'in-domain' });
    const withGlue = records => ({ server: 'P', parentZone: 'org', nsRrset: ['ns.example.org'], records });
    const resolution = ips => [{ status: 'DELEGATED', nsAddressResolutions: [{ nsName: 'ns.example.org', resolvedIps: ips }] }];

    const mismatch = summarizeNsAddressRows(buildNsAddressRows(
        [withGlue([record('ns.example.org', '192.0.2.1')])], resolution(['192.0.2.2']), null));
    assert.equal(mismatch.tone, 'warning');
    assert.equal(mismatch.text, 'NS 名 1 件: Glue と不一致 1 件');

    const noGlue = summarizeNsAddressRows(buildNsAddressRows([withGlue([])], resolution(['192.0.2.1']), null));
    assert.equal(noGlue.tone, 'success');
    assert.equal(noGlue.text, 'NS 名 1 件: 名前解決で取得 1 件');
});

test('Glue のログは短い判定を示し、A/AAAA ごとの失敗理由は子の詳細に残す', () => {
    const nsName = 'ns1.example.com';
    const info = [{ nsRrset: [nsName], records: [] }];
    for (const [lang, chipLabel, timeoutText, mismatchText, summaryText] of [
        ['ja', 'Glue と子の A/AAAA の照合', /タイムアウト/, /A: 不一致/, /Glue と不一致（一部は照合できず）/],
        ['en', 'Glue vs. child A/AAAA', /reason: timeout/i, /A: mismatch/, /Glue mismatch; comparison incomplete/]
    ]) {
        const { renderLogTree, buildNsAddressRows, summarizeNsAddressRows } = loadPage(lang).context;
        const glueMatch = {
            nsName, childIps: ['192.0.2.2'], status: 'MISMATCH_INCOMPLETE', success: false,
            records: [
                { type: 'A', status: 'MISMATCH', parentIps: ['192.0.2.1'], childIps: ['192.0.2.2'] },
                { type: 'AAAA', status: 'INCOMPLETE', parentIps: ['2001:db8::1'], childIps: null, error: 'TIMEOUT' }
            ]
        };
        const target = createElement();
        renderLogTree([{ server: '192.0.2.2', parent: null, status: 'GLUE_COMPARISON_INCOMPLETE', glueMatches: [glueMatch] }], target);
        const chip = collectElements(target).find(element => element.className === 'check-chip match-fail');
        assert.equal(chip.children[0].textContent, `⚠️ ${chipLabel} ${nsName}`);
        const detail = getElementText(chip.children[1]);
        assert.match(detail, lang === 'ja' ? /AAAA は比較できず/ : /AAAA could not be compared/);
        assert.match(detail, lang === 'ja' ? /A が不一致/ : /A mismatch/);
        assert.ok(chip.children[1].children.some(element => element.href === '#child-server-diagnostic-0'));
        assert.ok(chip.children[1].children.some(element => element.href === '#parent-address-comparison'));
        assert.doesNotMatch(detail, /TIMEOUT|192\.0\.2\.1|192\.0\.2\.2|2001:db8::1/);

        const fullDetailsTarget = createElement();
        const { buildDualLogView } = loadPage(lang).context;
        buildDualLogView([], [{
            server: '192.0.2.2', parent: '192.0.2.1', status: 'GLUE_COMPARISON_INCOMPLETE',
            glueMatches: [glueMatch]
        }], fullDetailsTarget);
        const childDetails = collectElements(fullDetailsTarget).find(element => element.id === 'child-server-diagnostic-0');
        assert.ok(childDetails);
        assert.match(getElementText(childDetails), timeoutText);
        assert.match(getElementText(childDetails), mismatchText);

        const nonAuthoritativeTarget = createElement();
        const nonAuthoritativeMatch = {
            ...glueMatch,
            records: glueMatch.records.map(record => record.type === 'AAAA'
                ? { ...record, error: 'NON_AUTHORITATIVE' }
                : record)
        };
        buildDualLogView([], [{
            server: '192.0.2.2', parent: '192.0.2.1', status: 'GLUE_COMPARISON_INCOMPLETE',
            glueMatches: [nonAuthoritativeMatch]
        }], nonAuthoritativeTarget);
        const nonAuthoritativeDetails = collectElements(nonAuthoritativeTarget)
            .find(element => element.id === 'child-server-diagnostic-0');
        assert.match(getElementText(nonAuthoritativeDetails), lang === 'ja'
            ? /非権威応答 \(AA=0\)/
            : /non-authoritative response \(AA=0\)/);

        assert.match(summarizeNsAddressRows(buildNsAddressRows(info, [{ glueMatches: [glueMatch] }])).text, summaryText);
        const [incomplete] = buildNsAddressRows(info, [{ glueMatches: [{ ...glueMatch, status: 'INCOMPLETE' }] }]);
        assert.equal(incomplete.status, 'INCOMPLETE');
    }
});

test('同じアドレスを Glue に持つ NS 名ごとの照合結果を、照合表とチップに表示する', () => {
    const { renderLogTree, buildNsAddressRows } = loadPageWithSearch();
    const nsNames = ['ns1.example.com', 'ns2.example.com'];
    const glueMatches = [
        { nsName: nsNames[0], parentIps: ['192.0.2.1'], childIps: ['192.0.2.1'], status: 'MATCH', success: true },
        { nsName: nsNames[1], parentIps: ['192.0.2.1'], childIps: ['192.0.2.99'], status: 'MISMATCH', success: false }
    ];
    const log = { server: '192.0.2.1', parent: null, status: 'LAME_DELEGATION_NOT_MATCH', glueMatches };
    const info = { nsRrset: nsNames, records: nsNames.map(name => ({ name, type: 'A', data: '192.0.2.1', classification: 'in-domain' })) };

    assert.deepEqual(Array.from(buildNsAddressRows([info], [log], null), row => [row.name, row.status]), [
        [nsNames[0], 'MATCH'],
        [nsNames[1], 'MISMATCH']
    ]);
    const target = createElement();
    renderLogTree([log], target);
    const chips = collectElements(target).filter(element => element.className.startsWith('check-chip'));
    assert.deepEqual(chips.map(chip => (chip.children[0] || chip).textContent), [
        `✅ Glue と子の A/AAAA の照合 ${nsNames[0]}`,
        `⚠️ Glue と子の A/AAAA の照合 ${nsNames[1]}`
    ]);
});

test('委任の乗っ取りの危険を要点の判定・項目・一覧に表示し、TLD 以外が返した NXDOMAIN は含めない', () => {
    const { buildSummary, summaryPanel } = loadBuildSummary();
    buildSummary([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { status: 'DELEGATED', nsAddressResolutions: [
            { nsName: 'ns1.expired.net', resolvedIps: [], status: 'NXDOMAIN', nxdomainZone: 'net' },
            { nsName: 'missing.example.org', resolvedIps: [], status: 'NXDOMAIN', nxdomainZone: 'example.org' }
        ] },
        { server: '192.0.2.20', serverName: 'ns.provider.example', status: 'UNEXPECTED_RESPONSE', lameDelegation: 'REFUSED' }
    ]);

    assert.equal(summaryPanel.children[0].textContent,
        '⚠️  異常検出: 第三者に委任を乗っ取られるおそれがあります。「委任の乗っ取りの危険」を確認してください');
    const item = summaryPanel.children[2].children.find(element => element.children[0].textContent === '委任の乗っ取りの危険');
    assert.equal(item.children[1].textContent, 'TLD を示す SOA Owner 付きで NXDOMAIN となった NS 名 1 件、ゾーンを提供していない委任先 1 台');
    assert.equal(item.className, 'summary-item warning');
    const risks = getElementText(summaryPanel.children[4]);
    assert.match(risks, /ns1\.expired\.net: この NS 名のアドレス解決では、TLD を示す SOA Owner（net）を含む権威 NXDOMAIN が返りました。/);
    assert.match(risks, /登録状態や第三者が登録可能かどうかは確認できません/);
    assert.match(risks, /192\.0\.2\.20 \(ns\.provider\.example\): この委任先は対象ゾーンへの問い合わせを拒否しました（REFUSED）。/);
    assert.match(risks, /本ツールは事業者の仕様や実際に作成可能かどうかを確認していません/);
    assert.doesNotMatch(risks, /missing\.example\.org/);
});

test('ゾーンを提供していない委任先と、TLDを示すSOA Owner付きNXDOMAINを、リスクとして示す', () => {
    for (const [lang, chipLabel, lameText, riskText] of [
        ['ja', '⚠️ 委任の乗っ取りの危険', /権威のない応答（AA=0）/, /委任の乗っ取りの危険: この NS 名のアドレス解決では、TLD を示す SOA Owner（net）を含む権威 NXDOMAIN が返りました/],
        ['en', '⚠️ Delegation hijack risk', /without authority \(AA=0\)/, /Delegation hijack risk: An authoritative NXDOMAIN response for this NS name included a TLD SOA owner \(net\)/]
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        const traceLog = [{
            server: '192.0.2.20', parent: null, status: 'LAME_DELEGATION_NO_AUTHORITY_NS', lameDelegation: 'NOT_AUTHORITATIVE'
        }];
        context.buildDualLogView([], traceLog, target);
        const elements = collectElements(target);
        const chip = collectElements(target).find(element => element.className === 'check-chip match-fail');
        assert.equal(chip.children[0].textContent, chipLabel);
        assert.equal(chip.open, true);
        assert.match(getElementText(chip.children[1]), lang === 'ja' ? /権威のない応答（AA=0）/ : /without authority \(AA=0\)/);
        assert.ok(chip.children[1].children.some(element => element.href === '#child-server-diagnostic-0'));
        const serverDetails = elements.find(element => element.id === 'child-server-diagnostic-0');
        assert.ok(serverDetails);
        assert.match(getElementText(serverDetails), lameText);
        assert.match(getElementText(serverDetails), lang === 'ja'
            ? /本ツールは事業者の仕様や実際に作成可能かどうかを確認していません/
            : /this checker does not verify provider policy or whether takeover is possible/);

        const nsName = 'ns1.expired.net';
        const [row] = context.buildNsAddressRows([{ nsRrset: [nsName], records: [] }], [{ nsAddressResolutions: [
            { nsName, resolvedIps: [], status: 'NXDOMAIN', nxdomainZone: 'net' }
        ] }], null);
        const table = createElement();
        context.renderParentChildComparison([row], table);
        assert.match(getElementText(table), riskText);
        assert.match(getElementText(table), lang === 'ja'
            ? /登録状態や第三者が登録可能かどうかは確認できません/
            : /does not verify registration status or whether a third party could register the name/);
    }
});

test('EDNS なしで再試行したサーバーを、ログのチップと所見に EDNS 非対応として日英で示す', () => {
    for (const [lang, chipLabel, findingText] of [
        ['ja', '⚠️ EDNS 非対応', /EDNS_NOT_SUPPORTED[\s\S]*192\.0\.2\.20 \(ns1\.example\.com\): EDNS 付きの問い合わせに FORMERR を返したため/],
        ['en', '⚠️ EDNS not supported', /EDNS_NOT_SUPPORTED[\s\S]*192\.0\.2\.20 \(ns1\.example\.com\): The server returned FORMERR/]
    ]) {
        const { context, elements } = loadPage(lang);
        const log = { server: '192.0.2.20', serverName: 'ns1.example.com', parent: null, status: 'SUCCESS', ednsFallback: true };
        const target = createElement();
        context.renderLogTree([log], target);
        const chip = collectElements(target).find(element => element.className === 'check-chip match-fail');
        assert.equal(chip.children[0].textContent, chipLabel);

        const parentDetailsTarget = createElement();
        context.buildDualLogView([], [log], parentDetailsTarget);
        const parentElements = collectElements(parentDetailsTarget);
        assert.ok(parentElements.some(element => element.className === 'log-detail-link' &&
            element.href === '#parent-server-diagnostic-trace-0'));
        const parentDetails = parentElements.find(element => element.id === 'parent-server-diagnostic-trace-0');
        assert.ok(parentDetails);
        assert.match(getElementText(parentDetails), lang === 'ja'
            ? /FORMERR を返したため/
            : /The server returned FORMERR/);
        assert.equal(parentElements.some(element => element.id === 'child-server-diagnostic-0'), false);

        const childDetailsTarget = createElement();
        context.buildDualLogView([], [{ ...log, server: '192.0.2.21', parent: log.server }], childDetailsTarget);
        const childElements = collectElements(childDetailsTarget);
        assert.ok(childElements.some(element => element.id === 'child-server-diagnostic-0'));

        context.buildSummary([{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }, log]);
        assert.match(getElementText(elements.get('summary-panel')), findingText);
    }
});

test('照合だけの項目に注記を表示し、親子間の NS 名の照合はサーバーごとに数える', () => {
    const { context, elements } = loadPage('ja');
    const comparison = {
        server: '9.9.9.9', parent: '1.0.0.1', status: 'SUCCESS', nsMatch: { success: true },
        alreadyTracedUnder: { server: '1.1.1.1', serverName: 'a.ns.com' }
    };
    const target = createElement();
    context.renderLogTree([comparison], target);
    const chip = collectElements(target).find(element => element.className === 'check-chip note-info');
    assert.equal(chip.children[0].textContent, 'ℹ️ この親サーバーの委任との照合のみ');
    assert.match(getElementText(chip.children[1]), /1\.1\.1\.1 \(a\.ns\.com\).*ここではこの親の委任との照合結果だけを示します/s);
    assert.ok(collectElements(chip.children[1]).some(element => element.href === '#parent-ns-comparison'));
    assert.ok(collectElements(chip.children[1]).some(element => element.href === '#child-ns-soa-comparison'));

    // 9.9.9.9 は 1 台目の親の委任と一致しないため、2 台目の親の委任と一致しても不一致として数える
    context.buildSummary([
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { server: '9.9.9.9', parent: '1.1.1.1', status: 'LAME_DELEGATION_NOT_MATCH', nsMatch: { success: false } },
        { server: '9.9.9.10', parent: '1.0.0.1', status: 'SUCCESS', nsMatch: { success: true } },
        comparison
    ]);
    const item = elements.get('summary-panel').children[2].children
        .find(element => element.children[0].textContent === '親子間の NS 名の照合');
    assert.equal(item.children[1].textContent, '不一致（1/2 台）');
});

test('非権威応答や DNS エラーを Glue の比較不能の理由として日英で表示する', () => {
    for (const [lang, nonAuthoritativeText, refusedText] of [
        ['ja', /A: 比較不能（理由：非権威応答 \(AA=0\)）/, /AAAA: 比較不能（理由：REFUSED）/],
        ['en', /A: could not compare \(reason: non-authoritative response \(AA=0\)\)/, /AAAA: could not compare \(reason: REFUSED\)/]
    ]) {
        const detail = loadPage(lang).context.buildGlueMatchText({ records: [
            { type: 'A', status: 'INCOMPLETE', error: 'NON_AUTHORITATIVE' },
            { type: 'AAAA', status: 'INCOMPLETE', error: 'REFUSED' }
        ] });
        assert.match(detail, nonAuthoritativeText);
        assert.match(detail, refusedText);
    }
});

test('レコード種別ごとの情報がない場合も、子のアドレス未取得を Glue の不一致とは表示しない', () => {
    const glueMatch = { nsName: 'ns1.example.com', parentIps: ['192.0.2.1'], childIps: null, success: false };
    for (const [lang, unavailable, mismatch] of [
        ['ja', /IP アドレスを取得できなかったため、Glue を照合できませんでした/, /不一致/],
        ['en', /Could not compare glue because no IP address was obtained/, /do not match|does not match|mismatch/]
    ]) {
        const detail = loadPage(lang).context.buildGlueMatchText(glueMatch);
        assert.match(detail, unavailable);
        assert.doesNotMatch(detail, mismatch);
    }
});

test('親サーバー間の Glue は NS アドレスの内訳とは別に表示する', () => {
    for (const [lang, addressLabel, glueLabel, addressText, glueText] of [
        ['ja', '委任先 NS の IP アドレス（Glue・名前解決）', '親サーバー間の Glue の IP アドレス',
            'NS 名 2 件: Glue と一致 1 件、名前解決で取得 1 件', '不一致の NS 名: 1 件'],
        ['en', 'Delegation NS addresses (glue / resolution)', 'Glue addresses across parent servers',
            '2 NS names: Matches glue (1), Resolved by name (1)', 'NS names with mismatched glue: 1']
    ]) {
        const { context, elements } = loadPage(lang);
        const names = ['ns.example.org', 'ns.example.net'];
        const record = { name: names[0], type: 'A', data: '192.0.2.1', classification: 'in-domain' };
        const infos = [{ nsRrset: names, records: [record] }, { nsRrset: names, records: [] }];
        const logs = [{ status: 'DELEGATED', nsAddressResolutions: [
            { nsName: names[0], resolvedIps: ['192.0.2.1'] },
            { nsName: names[1], resolvedIps: ['192.0.2.2'] }
        ] }];
        const rows = context.buildNsAddressRows(infos, logs, null);
        context.buildSummary(logs, false, null, null, rows);
        const items = elements.get('summary-panel').children[2].children;
        const address = items.find(item => item.children[0].textContent === addressLabel);
        const glue = items.find(item => item.children[0].textContent === glueLabel);
        assert.equal(address.children[1].textContent, addressText);
        assert.equal(address.className, 'summary-item success');
        assert.equal(glue.children[1].textContent, glueText);
        assert.equal(glue.className, 'summary-item warning');
        assert.equal(glue.href, '#parent-address-comparison');
    }
});

test('親サーバー間の NS 名と Glue アドレスを区別して表示し、それぞれの根拠へ移動する', () => {
    for (const [lang, nsLabel, glueLabel, match, mismatch, nsNote, glueNote] of [
        ['ja', '親サーバー間の委任先 NS 名', '親サーバー間の Glue の IP アドレス', '一致', '不一致の NS 名: 1 件',
            'NS の IP アドレスや TTL は比較しません', '親サーバー間の Glue 比較とは別の判定です'],
        ['en', 'Delegated NS names across parent servers', 'Glue addresses across parent servers', 'Match', 'NS names with mismatched glue: 1',
            'does not compare the NS addresses or TTLs', 'This differs from the glue comparison across parent servers']
    ]) {
        const { context, elements } = loadPage(lang);
        const name = 'ns.example.org';
        const infos = [
            { server: 'P1', nsRrset: [name], records: [{ name, type: 'A', data: '192.0.2.1' }] },
            { server: 'P2', nsRrset: [name], records: [] }
        ];
        const comparison = {
            status: 'MATCH', queriedServerCount: 2, respondingServerCount: 2,
            groups: [{ nsNames: [name], servers: [{ server: 'P1' }, { server: 'P2' }] }],
            missingServers: [], unavailableServers: []
        };
        const target = createElement();
        context.buildDualLogView(
            [{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.org。' }],
            [{ server: 'P1', parent: null, status: 'DELEGATED', nsAddressResolutions: [{ nsName: name, resolvedIps: ['192.0.2.1'] }] }],
            target, false, infos, comparison
        );
        const items = elements.get('summary-panel').children[2].children;
        const ns = items.find(item => item.children[0].textContent === nsLabel);
        const glue = items.find(item => item.children[0].textContent === glueLabel);
        assert.equal(ns.children[1].textContent, match);
        assert.equal(glue.children[1].textContent, mismatch);
        assert.equal(ns.href, '#parent-ns-comparison');
        assert.equal(glue.href, '#parent-address-comparison');
        const panel = target.children[0].children[2];
        const nodes = collectElements(panel);
        assert.equal(nodes.find(node => node.id === 'parent-ns-comparison').textContent, nsLabel);
        const parentBody = panel.children[1];
        assert.equal(parentBody.children[0].id, 'parent-ns-comparison');
        assert.ok(parentBody.children[1].textContent.includes(nsNote));
        assert.ok(parentBody.children[2].className.startsWith('parent-ns-comparison'));
        assert.ok(nodes.find(node => node.id === 'parent-address-comparison'));
        const text = getElementText(panel);
        assert.ok(text.includes(nsNote));
        assert.ok(text.includes(glueNote));
        assert.match(text, /192\.0\.2\.1.*1\/2/);
        const notes = nodes.find(node => node.className === 'glue-note glue-column-notes');
        const table = nodes.find(node => node.className === 'glue-table' &&
            node.children[0].children[0].children.length === 5);
        const labels = table.children[0].children[0].children.map(cell => cell.textContent);
        assert.deepEqual(notes.children.map(item => item.children[0].textContent), labels.map(label => `${label}: `));
        assert.match(getElementText(notes.children[1]), lang === 'ja' ? /比較に使える応答を返した親サーバー数/ : /parent servers that provided usable responses/);
        assert.match(getElementText(notes.children[2]), lang === 'ja' ? /ADDITIONAL SECTION を取得できた台数/ : /ADDITIONAL data was obtained/);
        assert.match(getElementText(notes.children[3]), lang === 'ja' ? /委任先サーバーの権威応答/ : /authoritative responses from the delegated server/);
        assert.match(getElementText(notes.children[3]), lang === 'ja'
            ? /そのレコード種別を比較不能とし、通常の名前解決結果で代用しません/
            : /that record type cannot be compared; ordinary name resolution is not used as a substitute/);

        const empty = createElement();
        context.renderGlueInfo([], empty);
        assert.equal(empty.children[0].id, 'parent-ns-comparison');
        assert.ok(empty.children[1].textContent.includes(nsNote));
        assert.equal(empty.children[2].className, 'empty-log');
        assert.ok(collectElements(empty).find(node => node.id === 'parent-ns-comparison'));
        assert.ok(collectElements(empty).find(node => node.id === 'parent-address-comparison'));
        assert.ok(!collectElements(empty).find(node => node.className === 'glue-note glue-column-notes'));
    }
});

test('親サーバー間の Glue は、その NS 名を委任として返したサーバーだけで比較する', () => {
    const { buildNsAddressRows, summarizeGlueConsistency } = loadPageWithSearch();
    const glue = name => ({ name, type: 'A', data: '192.0.2.1', classification: 'in-domain' });
    const infos = [
        { nsRrset: ['ns1.example.org', 'ns2.example.org'], records: [glue('ns1.example.org'), glue('ns2.example.org')] },
        { nsRrset: ['ns1.example.org'], records: [glue('ns1.example.org')] },
        { nsRrset: [], records: [] }
    ];
    const rows = buildNsAddressRows(infos, [], null);
    assert.deepEqual(Array.from(rows, row => row.glueServerCount), [2, 1]);
    assert.ok(rows.every(row => !row.glueInconsistent));
    assert.equal(summarizeGlueConsistency(rows).tone, 'success');

    infos[1].records = [];
    const inconsistent = buildNsAddressRows(infos, [], null);
    assert.deepEqual(Array.from(inconsistent, row => row.glueInconsistent), [true, false]);
});

test('親サーバー間の Glue は比較可能な応答の範囲を示す', () => {
    for (const [lang, expected] of [
        ['ja', ['未確認', '比較対象の Glue なし', '未比較（NS 名ごとに比較対象が最大 1 台）', '比較できた範囲で不一致なし（NS 名ごとに最大 2 台）']],
        ['en', ['Not checked', 'No glue to compare', 'Not compared (at most one server per NS name)', 'No mismatch in comparable responses (up to 2 servers per NS name)']]
    ]) {
        const { context } = loadPage(lang);
        const record = { name: 'ns.example.org', type: 'A', data: '192.0.2.1' };
        const info = records => ({ nsRrset: ['ns.example.org'], records });
        const cases = [[], [info([]), info([])], [info([record])], [info([record]), info([record])]];
        cases.forEach((infos, index) => {
            const rows = context.buildNsAddressRows(infos, [], null);
            const summary = context.summarizeGlueConsistency(rows);
            assert.equal(summary.text, expected[index]);
            assert.equal(summary.tone, index === 3 ? 'success' : 'info');
        });
    }
});

test('ゾーン頂点探索ログの先頭に、名前ごとにまとめた探索の流れを表示し、サーバー別の応答は畳む', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    const zoneApexLog = [
        { server: 'a.root', parent: null, status: 'FOLLOW_DELEGATION', qname: 'jp' },
        { server: 'ns1', parent: 'a.root', status: 'AUTHORITATIVE_NO_DELEGATION', qname: 'co.jp' },
        { server: 'ns1', parent: 'a.root', status: 'AUTHORITATIVE_NO_DELEGATION', qname: 'co.jp' },
        { server: 'ns2', parent: 'a.root', status: 'NETWORK_ERROR', qname: 'co.jp' },
        { server: 'ns1', parent: 'a.root', status: 'AUTHORITATIVE_NO_DELEGATION', qname: 'example.co.jp' },
        { server: 'ns1', parent: 'a.root', status: 'NO_DELEGATION_FOR_QNAME', qname: 'example.co.jp' },
        { server: 'ns1', parent: 'a.root', status: 'ZONE_APEX_FOUND', qname: 'jp', detail: 'ゾーン頂点を確定: jp。親ゾーンの委任情報を使用して検査します。' }
    ];
    buildDualLogView(zoneApexLog, [], target);

    const elements = collectElements(target);
    const steps = elements.filter(element => element.className.startsWith('path-step'));
    assert.deepEqual(steps.map(step => step.textContent), [
        '.', 'jp 委任 (ゾーン頂点)', 'co.jp 委任なし ⚠️', 'example.co.jp 委任なし'
    ]);
    assert.ok(steps[1].className.includes('apex'));
    assert.ok(steps[2].className.includes('problem'));

    const nested = elements.find(element => element.className === 'log-collapsible nested');
    assert.equal(nested.children[0].textContent, 'サーバー別のログ（7 件）');
    assert.equal(nested.open, true);
});

test('委任先の CNAME を日英の警告と探索ログに表示する', () => {
    const detail = '委任先で入力名の CNAME (example.com -> alias.example.net) を検出しました。親にはこの名前への委任があります。正常なゾーン頂点では CNAME は SOA・NS と共存できません。ゾーン設定または委任先の応答を確認してください。CNAME の参照先は追跡せず、委任の検査を終了します。 (9.9.9.9)';
    const log = [
        { id: 'referral', server: 'ns.com', parent: null, status: 'FOLLOW_DELEGATION', qname: 'example.com' },
        { server: 'ns.example.com', parentLogId: 'referral', status: 'DELEGATED_CNAME_FOUND', qname: 'example.com', detail }
    ];
    for (const [lang, verdict, label] of [
        ['ja', '要確認: 入力名への委任がある一方、委任先が CNAME を返しました', 'example.com 委任先で CNAME ⚠️'],
        ['en', 'Review needed: The parent delegated this name, but a delegated server returned a CNAME', 'example.com CNAME at delegated name ⚠️']
    ]) {
        const { context, elements } = loadPage(lang);
        context.buildSummary(log);
        assert.match(elements.get('summary-panel').children[0].textContent, new RegExp(verdict));
        const translated = context.translateDetail(detail, 'DELEGATED_CNAME_FOUND');
        assert.match(translated, /example\.com -> alias\.example\.net/);
        if (lang === 'en') assert.match(translated, /Check the zone configuration or the delegated server's response/);
        else assert.equal(translated, detail);
        const target = createElement();
        context.buildDualLogView(log, [], target);
        const elementsInLog = collectElements(target);
        assert.ok(elementsInLog.some(element => element.className.includes('path-step') && element.textContent === label && element.className.includes('problem')));
        assert.ok(elementsInLog.some(element => element.className === 'server-status ERROR-bg status-badge' && element.textContent === 'DELEGATED_CNAME_FOUND'));
    }
});

test('CNAME_FOUND の英語表示に CNAME の所有者と参照先を含める', () => {
    const { context } = loadPage('en');
    const translated = context.translateDetail(
        '入力名は CNAME (www.example.com -> alias.example.net) です。',
        'CNAME_FOUND'
    );
    assert.match(translated, /www\.example\.com/);
    assert.match(translated, /alias\.example\.net/);
});

test('探索の流れは qname がないログでは表示せず、問題がなければサーバー別の応答を閉じる', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const target = createElement();
    buildDualLogView([
        { server: 'ns1', parent: null, status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }
    ], [], target);
    const elements = collectElements(target);
    assert.equal(elements.filter(element => element.className === 'zone-apex-path').length, 0);
    assert.ok(!elements.find(element => element.className === 'log-collapsible nested').open);
});

test('探索の流れは応答がない名前を未判定とし、明示的な委任なしを区別する', () => {
    for (const [lang, expected] of [
        ['ja', ['timeout.jp 未判定 ⚠️', 'limit.jp 未判定 ⚠️', 'absent.jp 委任なし']],
        ['en', ['timeout.jp undetermined ⚠️', 'limit.jp undetermined ⚠️', 'absent.jp not delegated']]
    ]) {
        const { context } = loadPage(lang);
        const target = createElement();
        context.renderZoneApexPath([
            { qname: 'timeout.jp', status: 'NETWORK_ERROR' },
            { qname: 'limit.jp', status: 'QUERY_LIMIT_EXCEEDED' },
            { qname: 'absent.jp', status: 'NO_DELEGATION_FOR_QNAME' }
        ], '', target);
        const steps = collectElements(target).filter(element => element.className.startsWith('path-step'));
        assert.deepEqual(steps.slice(1).map(step => step.textContent), expected);
    }
});

test('SOA が全サーバーで一致するときは最初の 1 件だけ展開し、不一致のときは全サーバーで展開する', () => {
    const { renderLogTree } = loadPageWithSearch();
    const record = { mname: 'ns1.example.com', rname: 'hostmaster.example.com', serial: 42, refresh: 1, retry: 1, expire: 1, minimum: 1, ttl: 60 };
    const soaChips = (comparisonStatus, success) => {
        const target = createElement();
        renderLogTree(['192.0.2.1', '192.0.2.2', '192.0.2.3'].map(server => ({
            server, parent: null, status: 'SUCCESS',
            soaMatch: { success, zone: 'example.com', record, comparisonStatus, comparedCount: 3, totalCount: 3 }
        })), target);
        return collectElements(target).filter(element => element.className.startsWith('check-chip'));
    };

    const matching = soaChips('MATCH', true);
    assert.deepEqual(matching.map(chip => chip.children.length > 0), [true, false, false]);
    assert.deepEqual(matching.map(chip => getElementText(chip.children[0] || chip).trim()), [
        '✅ SOA の権威応答（AA フラグ） シリアル番号 42',
        '✅ SOA の権威応答（AA フラグ） シリアル番号 42 (上と同一)',
        '✅ SOA の権威応答（AA フラグ） シリアル番号 42 (上と同一)'
    ]);

    const mismatching = soaChips('MISMATCH', false);
    assert.equal(mismatching.length, 3);
    assert.ok(mismatching.every(chip => chip.open === true && chip.children.length === 2));
});

test('委任先 NS の冗長性を、NS 名の数・アドレスの共有・ネットワーク・IPv4/IPv6 の有無で判定し、要点に表示する', () => {
    const { context, elements } = loadPage('ja');
    const row = (name, ips, glue = []) => ({ name, ips, glue: glue.map(address => ({ address })) });
    const check = rows => {
        const result = context.summarizeNsRedundancy(rows);
        return [result.tone, result.text];
    };

    const healthyRows = [
        row('ns1.example.com', ['192.0.2.1', '2001:db8::1']),
        row('ns2.example.net', [], ['198.51.100.1', '2001:db8:1::1'])
    ];
    const counts = 'NS 名: 2 件、IP アドレス: 4 個（IPv4 アドレス: 2 個・IPv6 アドレス: 2 個）、ネットワーク: 4 個';
    assert.deepEqual(check(healthyRows), ['success', `問題なし（${counts}）`]);
    const target = createElement();
    context.renderNsRedundancy(healthyRows, target);
    assert.equal(target.children[2].children[0].textContent, counts);
    const healthyPage = loadPage('ja');
    healthyPage.context.buildSummary([{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }], false, null, null, healthyRows);
    const healthyItem = healthyPage.elements.get('summary-panel').children[2].children.find(element => element.children[0].textContent === 'NS の冗長性');
    assert.equal(healthyItem.children[1].textContent, `問題なし（${counts}）`);
    assert.deepEqual(check([row('ns1.example.com', ['192.0.2.1'])]),
        ['warning', 'NS 名が 1 つだけです、すべての IP アドレスが同じネットワーク（192.0.2.0/24）にあります、IPv6 アドレスがありません']);
    const warningTarget = createElement();
    context.renderNsRedundancy([row('ns1.example.com', ['192.0.2.1'])], warningTarget);
    assert.equal(warningTarget.children[2].children[0].textContent,
        'NS 名: 1 件、IP アドレス: 1 個（IPv4 アドレス: 1 個・IPv6 アドレス: 0 個）、ネットワーク: 1 個');
    // 圧縮表記の IPv6 も /48 で同じネットワークとみなす
    assert.deepEqual(check([row('ns1.example.com', ['2001:db8::1']), row('ns2.example.com', ['2001:db8:0:1::1'])]),
        ['warning', 'すべての IP アドレスが同じネットワーク（2001:db8:0::/48）にあります、IPv4 アドレスがありません']);
    assert.equal(check([row('ns1.example.com', ['192.0.2.1']), row('ns2.example.com', ['192.0.2.1'])])[1],
        'ns1.example.com、ns2.example.com が同じ IP アドレス 192.0.2.1 を使っています、すべての IP アドレスが同じネットワーク（192.0.2.0/24）にあります、IPv6 アドレスがありません');

    context.buildSummary([{ status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' }], false, null, null,
        [row('ns1.example.com', ['192.0.2.1'])]);
    const item = elements.get('summary-panel').children[2].children.find(element => element.children[0].textContent === 'NS の冗長性');
    assert.equal(item.className, 'summary-item warning');
    assert.match(item.children[1].textContent, /^NS 名が 1 つだけです/);
});

test('NS の冗長性の件数を英語でも項目と区別して表示する', () => {
    const { context } = loadPage('en');
    const rows = [
        { name: 'ns1.example.com', ips: ['192.0.2.1', '2001:db8::1'], glue: [] },
        { name: 'ns2.example.com', ips: ['198.51.100.1', '2001:db8:1::1'], glue: [] }
    ];
    const counts = 'NS names: 2, addresses: 4 (IPv4: 2 addresses, IPv6: 2 addresses), networks: 4';
    assert.equal(context.summarizeNsRedundancy(rows).text, `No issues (${counts})`);
    const target = createElement();
    context.renderNsRedundancy(rows, target);
    assert.equal(target.children[2].children[0].textContent, counts);
});

test('TCP で応答しない委任先を、ログのチップ・所見・要点に表示する', () => {
    const { context, elements } = loadPage('ja');
    const logs = [
        { status: 'ZONE_APEX_FOUND', detail: 'ゾーン頂点を確定: example.com。' },
        { server: '192.0.2.20', serverName: 'ns1.example.com', parent: null, status: 'SUCCESS', tcpCheck: { success: false, error: 'TIMEOUT' } },
        { server: '192.0.2.21', serverName: 'ns2.example.com', parent: null, status: 'SUCCESS', tcpCheck: { success: true } }
    ];
    const target = createElement();
    context.renderLogTree(logs.slice(1), target);
    const chips = collectElements(target).filter(element => element.className.startsWith('check-chip'));
    assert.deepEqual(chips.map(chip => (chip.children[0] || chip).textContent), ['⚠️ TCP で応答なし', '✅ TCP で応答']);
    assert.match(getElementText(chips[0].children[1]), /理由: タイムアウト/);
    assert.match(getElementText(chips[0].children[1]), /委任追跡の NS・SOA 問い合わせとは独立した確認/);
    assert.ok(chips[0].children[1].children.some(element => element.href === '#child-server-diagnostic-0'));
    const fullDetailsTarget = createElement();
    context.buildDualLogView([], logs.slice(1), fullDetailsTarget);
    assert.match(getElementText(collectElements(fullDetailsTarget).find(element => element.id === 'child-server-diagnostic-0')),
        /理由：タイムアウト/);

    context.buildSummary(logs);
    const panel = elements.get('summary-panel');
    const item = panel.children[2].children.find(element => element.children[0].textContent === 'TCP での応答');
    assert.deepEqual([item.children[1].textContent, item.className], ['応答なし 1/2 台', 'summary-item warning']);
    assert.match(getElementText(panel), /TCP_NOT_RESPONDING[\s\S]*192\.0\.2\.20 \(ns1\.example\.com\): TCP での SOA の問い合わせに応答がありません（TIMEOUT）。/);
});

test('タイムアウトの理由と独立した TCP 応答確認を日英の委任追跡ログに表示する', () => {
    const log = {
        server: '192.0.2.20', parent: null, status: 'LAME_DELEGATION_TIMEOUT',
        detail: 'UDP での NS 問い合わせがタイムアウトしました。 (UDP 送信: 3 回) (キャッシュした結果を再利用)',
        tcpCheck: { success: false, error: 'TIMEOUT' }
    };
    for (const [language, reason, separate] of [
        ['ja', /UDP での NS 問い合わせ.*UDP 送信: 3 回.*キャッシュした結果を再利用/, /委任追跡の NS・SOA 問い合わせとは独立した確認/],
        ['en', /NS query over UDP timed out.*UDP transmissions: 3.*cached result reused/, /separate from the NS and SOA queries/]
    ]) {
        const { context } = loadPage(language);
        const target = createElement();
        context.renderLogTree([log], target);
        const text = getElementText(target);
        assert.match(text, reason);
        assert.match(text, separate);
    }
});

test('アドレスも Glue もない NS 名がある場合は、冗長性の確認が不完全であることを要点と詳細に示す', () => {
    const { context } = loadPage('ja');
    const rows = [
        { name: 'ns1.example.com', ips: ['192.0.2.1', '2001:db8::1'], glue: [] },
        { name: 'ns2.example.com', ips: [], glue: [] }
    ];
    const result = context.summarizeNsRedundancy(rows);
    assert.deepEqual([result.tone, result.text], ['warning', '確認不完全（IP アドレスを確認できない NS 名: ns2.example.com）']);

    const target = createElement();
    context.renderNsRedundancy(rows, target);
    const text = getElementText(target);
    assert.match(text, /⚠️ 確認不完全（IP アドレスを確認できない NS 名: ns2\.example\.com）/);
    assert.doesNotMatch(text, /冗長性の問題は見つかりませんでした/);
});

test('A・AAAA の一部を確認できなかった NS 名がある場合も、冗長性の確認を不完全とし、アドレス種別などを断定しない', () => {
    const { context } = loadPage('ja');
    // AAAA の権威応答がタイムアウトし、IPv4 だけを取得できた NS 名 (親には IPv6 の Glue がある)
    const result = context.summarizeNsRedundancy([
        { name: 'ns1.example.com', ips: ['192.0.2.1'], glue: [{ address: '192.0.2.1' }, { address: '2001:db8::1' }], status: 'INCOMPLETE' },
        { name: 'ns2.example.com', ips: ['192.0.2.2'], glue: [], status: 'RESOLVED' }
    ]);
    assert.deepEqual([result.tone, result.text], ['warning', '確認不完全（IP アドレスを確認できない NS 名: ns1.example.com）']);
});

test('ログのすべての詳細リンクが、親・子の権威サーバー応答にある詳細を指す', () => {
    const { buildDualLogView } = loadPageWithSearch();
    const glueMatch = {
        nsName: 'ns1.example.com', childIps: ['192.0.2.2'], status: 'MISMATCH_INCOMPLETE', success: false,
        records: [{ type: 'AAAA', status: 'INCOMPLETE', parentIps: ['2001:db8::1'], childIps: null, error: 'TIMEOUT' }]
    };
    const resolutions = [{ nsName: 'ns.alias.example.net', status: 'CNAME', canonicalName: 'x.example.net', resolvedIps: [], referralServer: '192.0.2.1' }];
    const flagged = {
        lameDelegation: 'REFUSED', ednsFallback: true, tcpCheck: { success: false, error: 'TIMEOUT' },
        rfc9471: '採用せず', fallbackAddressNotes: ['192.0.2.9'], addressSelectionNotes: ['192.0.2.8'],
        nsAddressResolutions: resolutions, nsResolutionWarning: { names: ['ns.alias.example.net'] }
    };
    const zoneApexLog = [{ server: '192.0.2.1', parent: null, status: 'FOLLOW_DELEGATION', qname: 'example.com', ...flagged }];
    const traceLog = [
        { server: '192.0.2.1', parent: null, status: 'DELEGATED', ...flagged },
        {
            server: '192.0.2.2', parent: '192.0.2.1', status: 'LAME_DELEGATION_NOT_MATCH', ...flagged,
            nsMatch: { success: false, parentNs: ['a.example.com'], childNs: ['b.example.com'] },
            childNsInfo: { nsRrset: ['b.example.com'], differingNsNames: ['b.example.com'], comparisonStatus: 'MISMATCH' },
            glueMatches: [glueMatch],
            soaMatch: { success: false, zone: 'example.com', record: null, failure: { status: 'LAME_DELEGATION_TIMEOUT', detail: 'x' }, comparisonStatus: 'INCOMPLETE', comparedCount: 0, totalCount: 1 },
            alreadyTracedUnder: { server: '192.0.2.99' }
        },
        { server: '192.0.2.3', parent: null, childOnly: true, status: 'SUCCESS', soaMatch: { success: true, zone: 'example.com', record: { serial: 1 }, comparisonStatus: 'MATCH', comparedCount: 1, totalCount: 1 } },
        { server: '192.0.2.50', parent: null, childOnly: true, status: 'LAME_DELEGATION_INVALID_NS_NAME', detail: 'x' }
    ];
    for (const childNsComparison of [null, { status: 'MISMATCH', groups: [], missingServers: [], unavailableServers: [], differingNsNames: ['b.example.com'], childOnlyNs: [], invalidNsNames: [] }]) {
        const target = createElement();
        buildDualLogView(zoneApexLog, traceLog, target, false, undefined, undefined, childNsComparison, null);
        const elements = collectElements(target);
        const referralDetails = elements.find(element => element.id === 'parent-referral-zone-0');
        const referralItems = referralDetails.children.filter(element => element.className === 'comparison-detail-item');
        const nsResolutionDetails = elements.find(element => element.id === 'parent-ns-resolution-trace-0');
        const ids = new Set(elements.map(element => element.id).filter(Boolean));
        const links = elements.filter(element => element.className === 'log-detail-link');
        assert.ok(nsResolutionDetails.children.some(element => element.className === 'comparison-detail-item'));
        assert.equal(referralItems.length, 3);
        assert.ok(links.length > 10);
        const broken = links.map(link => link.href.slice(1)).filter(id => !ids.has(id));
        assert.deepEqual(broken, []);
    }
});
