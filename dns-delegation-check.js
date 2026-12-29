import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import dnsPacket from 'dns-packet';	// https://github.com/mafintosh/dns-packet
import { fileURLToPath } from 'url';
import {
    isIPv6,
    isPublicDnsServerAddress as isPublicServerIP,
    normalizeDnsName,
    isSubdomainOrEqual,
    hasParentChildRelationship,
    isInBailiwickGlue,
    classifyReferralAddressRecords,
    getReferralNameserverCandidates,
    isValidReferral,
    createDnsResponseCache,
    getCacheEntry,
    setCacheEntry,
    NAMESERVER_IP_CACHE_TTL,
    NAMESERVER_NEGATIVE_CACHE_TTL,
    createQueryBudget,
    queryDirectlyUDP,
    queryDirectlyTCP,
    resolveServerIPs,
    resolveServerIPsDetailed
} from 'dns-self-resolver';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// 再送・TCP フォールバックを含む、1 リクエストあたりの DNS メッセージ送信数の上限。
const MAX_QUERIES_PER_TRACE = 1000;
// 1 つの referral から追跡する NS アドレス数の上限。
const MAX_NS_ADDRESSES_PER_REFERRAL = 32;
// 親の委任にはなく子の権威サーバーだけが返す NS 名について、追加で問い合わせる NS 名の上限。
const MAX_CHILD_ONLY_NS_NAMES = 16;
const MAX_CONCURRENT_TRACES = 8;
const MAX_CONCURRENT_TRACES_PER_CLIENT = 2;
const RATE_LIMIT_WINDOW_MS = 60000;
const RATE_LIMIT_MAX_REQUESTS_PER_CLIENT = 10;
const REFERRAL_GLUE_POLICY = 'in-domain-only';

const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const recordCheckHtml = fs.readFileSync(path.join(__dirname, 'dns-record-check', 'index.html'), 'utf8');
const inlineScriptHashes = [indexHtml, recordCheckHtml].flatMap(html =>
    [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)]
        .map(([, script]) => `'sha256-${crypto.createHash('sha256').update(script, 'utf8').digest('base64')}'`)
);
const CONTENT_SECURITY_POLICY = [
    "default-src 'none'",
    `script-src ${inlineScriptHashes.join(' ') || "'none'"}`,
    "style-src 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'"
].join('; ');

function createApp({
    queryDirectlyUDP: queryUDP = queryDirectlyUDP, queryDirectlyTCP: queryTCP, resolveServerIPs: resolveIPs = resolveServerIPs
} = {}) {
    const app = express();
    app.disable('x-powered-by');
    // nginx 等のローカルリバースプロキシ経由の X-Forwarded-For のみ信頼する。
    app.set('trust proxy', 'loopback');
    app.use((req, res, next) => {
        res.set({
            'Content-Security-Policy': CONTENT_SECURITY_POLICY,
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin'
        });
        next();
    });
    app.use(express.json({ limit: '1kb' }));
    app.use(express.static(path.join(__dirname, 'public')));
    app.get(['/','/en','/en/'], (req, res) => {
        const isEnglish = req.path.startsWith('/en');
        const html = isEnglish
            ? indexHtml.replace('<html lang="ja">', '<html lang="en">')
                .replace('<title>DNS委任チェッカー</title>', '<title>DNS Delegation Checker</title>')
            : indexHtml;
        res.type('html').send(html);
    });
    app.get(['/dns-record-check', '/dns-record-check/'], (req, res) => {
        res.type('html').send(recordCheckHtml);
    });
    const dnsDependencies = {
        queryDirectlyUDP: queryUDP, resolveServerIPs: resolveIPs, nsAddressCache: createDnsResponseCache(),
        ...(queryTCP ? { queryDirectlyTCP: queryTCP } : {})
    };
    app.post('/api/trace', (req, res) => handleTrace(req, res, dnsDependencies));
    app.post(['/api/record-check', '/dns-record-check/api/record-check'],
        (req, res) => handleTrace(req, res, dnsDependencies, true));

    // 不正な JSON 等でスタックトレースを含む既定のエラーページを返さない。
    app.use((error, req, res, next) => {
        if (res.headersSent) return next(error);
        const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
        if (status === 500) console.error('[http]', error);
        res.status(status).json({ success: false, error: status === 500 ? '内部エラーが発生しました。' : '不正なリクエストです。' });
    });
    return app;
}

const activeTracesByClient = new Map();
const recentRequestsByClient = new Map();
let activeTraceCount = 0;

function pruneRateLimitEntries(now) {
    for (const [client, timestamps] of recentRequestsByClient) {
        const recent = timestamps.filter(timestamp => now - timestamp < RATE_LIMIT_WINDOW_MS);
        if (recent.length > 0) recentRequestsByClient.set(client, recent);
        else recentRequestsByClient.delete(client);
    }
}
setInterval(() => pruneRateLimitEntries(Date.now()), RATE_LIMIT_WINDOW_MS).unref();

function acquireTraceSlot(req, res) {
    const client = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const recent = (recentRequestsByClient.get(client) || []).filter(timestamp => now - timestamp < RATE_LIMIT_WINDOW_MS);

    if (recent.length >= RATE_LIMIT_MAX_REQUESTS_PER_CLIENT) {
        res.set('Retry-After', String(Math.ceil((RATE_LIMIT_WINDOW_MS - (now - recent[0])) / 1000)));
        res.status(429).json({ success: false, error: 'リクエストが多すぎます。しばらく待ってから再度お試しください。' });
        return null;
    }
    if (activeTraceCount >= MAX_CONCURRENT_TRACES || (activeTracesByClient.get(client) || 0) >= MAX_CONCURRENT_TRACES_PER_CLIENT) {
        res.set('Retry-After', '10');
        res.status(503).json({ success: false, error: 'サーバーが混み合っています。しばらく待ってから再度お試しください。' });
        return null;
    }

    recent.push(now);
    recentRequestsByClient.set(client, recent);
    activeTraceCount++;
    activeTracesByClient.set(client, (activeTracesByClient.get(client) || 0) + 1);

    let released = false;
    return () => {
        if (released) return;
        released = true;
        activeTraceCount--;
        const remaining = (activeTracesByClient.get(client) || 1) - 1;
        if (remaining > 0) activeTracesByClient.set(client, remaining);
        else activeTracesByClient.delete(client);
    };
}

function normalizeUserDomain(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';

    const candidate = raw.replace(/^https?:\/\//i, '').replace(/\/$/, '');
    const normalized = normalizeDnsName(candidate);

    if (!normalized || normalized === 'localhost') return '';
    if (normalized.length > 253) return '';
    if (!/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(normalized)) {
        return '';
    }

    return normalized;
}

function summarizeRfc9471Referral(nsRecords, additionals, retryFrom = '', parentZone) {
    const delegatedZone = normalizeDnsName(nsRecords[0]?.name);
    const nsNames = nsRecords.map(record => normalizeDnsName(record.data));
    const { inDomainGlueRecords, siblingGlueRecords, unrelatedAddressRecords } = classifyReferralAddressRecords(additionals, nsNames, delegatedZone, parentZone);
    const inDomainNs = nsNames.filter(nsName => isSubdomainOrEqual(nsName, delegatedZone));
    const inDomainGlueNames = [...new Set(inDomainGlueRecords
        .map(record => normalizeDnsName(record.name)))];
    const missingInDomainGlueNames = inDomainNs.filter(nsName => !inDomainGlueNames.includes(nsName));
    const transportNote = retryFrom === 'udp-truncated'
        ? 'UDP 応答は TC=1 のため TCP で再取得しました。'
        : 'UDP 応答は TC=0 でした。';
    const inDomainNote = inDomainNs.length === 0
        ? 'in-domain NS はありません。'
        : missingInDomainGlueNames.length === 0
            ? `in-domain glue: [${inDomainGlueNames.join(', ')}]`
            : `ADDITIONAL SECTION に存在しない in-domain NS [${missingInDomainGlueNames.join(', ')}] は、親ゾーンで利用可能な glue が存在するかは応答だけでは判定できません。`;
    const siblingNote = siblingGlueRecords.length > 0
        ? `ADDITIONAL SECTION の [${siblingGlueRecords.map(record => `${normalizeDnsName(record.name)}: ${record.data}`).join(', ')}] は sibling glue ですが、本ツールの動作モードが strict glue のため採用せず、名前解決を行います。`
        : '';
    const unrelatedNote = unrelatedAddressRecords.length > 0
        ? `ADDITIONAL SECTION の [${unrelatedAddressRecords.map(record => `${normalizeDnsName(record.name)}: ${record.data}`).join(', ')}] は RFC 9499 では unrelated に分類されるため、偽装アドレスを使わせる攻撃への対策として採用せず、名前解決を行います。`
        : '';

    return [transportNote, inDomainNote, siblingNote, unrelatedNote].filter(Boolean).join('\r');
}

function buildGlueInfo(additionals, nsRecords, parentZone, server, serverName) {
    const delegatedZone = normalizeDnsName(nsRecords[0]?.name);
    const nsNames = nsRecords.map(record => normalizeDnsName(record.data));
    const { inDomainGlueRecords, siblingGlueRecords, unrelatedAddressRecords } =
        classifyReferralAddressRecords(additionals, nsNames, delegatedZone, parentZone);

    return {
        server,
        serverName,
        parentZone: parentZone || '.',
        delegatedZone,
        records: additionals.filter(record => record.type !== 'OPT').map(record => ({
            ...record,
            classification: inDomainGlueRecords.includes(record) ? 'in-domain'
                : siblingGlueRecords.includes(record) ? 'sibling domain'
                : unrelatedAddressRecords.includes(record) ? 'unrelated'
                : null
        }))
    };
}

function getDelegationNsRrset(nsRecords, delegatedZone) {
    return [...new Set(nsRecords
        .filter(record => record.type === 'NS' && normalizeDnsName(record.name) === delegatedZone)
        .map(record => normalizeDnsName(record.data)))].sort();
}

function summarizeNsRrsets(infos) {
    const groupsByRrset = new Map();
    const missingServers = [];
    const unavailableServers = [];

    for (const info of infos) {
        const server = {
            server: info.server, serverName: info.serverName || '',
            ...(info.childOnly ? { childOnly: true } : {})
        };
        if (info.nsRrset === null) {
            unavailableServers.push({ ...server, error: info.error || '', detail: info.detail || '' });
        } else if (info.nsRrset.length === 0) {
            missingServers.push(server);
        } else {
            const key = JSON.stringify(info.nsRrset);
            if (!groupsByRrset.has(key)) groupsByRrset.set(key, { nsNames: info.nsRrset, servers: [] });
            groupsByRrset.get(key).servers.push(server);
        }
    }

    const groups = [...groupsByRrset.values()];
    const inconsistent = groups.length > 1 || (groups.length > 0 && missingServers.length > 0);
    const status = inconsistent
        ? unavailableServers.length > 0 ? 'MISMATCH_INCOMPLETE' : 'MISMATCH'
        : groups.length === 0
            ? unavailableServers.length > 0 ? 'INCOMPLETE' : 'NO_RRSET'
            : unavailableServers.length > 0
                ? 'INCOMPLETE'
                : infos.length < 2 ? 'SINGLE_SERVER' : 'MATCH';

    return {
        status,
        queriedServerCount: infos.length,
        respondingServerCount: infos.length - unavailableServers.length,
        groups,
        missingServers,
        unavailableServers
    };
}

function getChildServerLogs(traceLog) {
    const childServerLogs = traceLog.filter(log => Object.hasOwn(log, 'childNsRrset'));
    return [...new Map(childServerLogs.map(log => [log.server, log])).values()];
}

function findAuthoritativeCname(response, name) {
    if (response.error || (response.rcode !== undefined && !['NOERROR', 'NXDOMAIN'].includes(response.rcode)) ||
        !(response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024))) return null;
    const answers = response.answers || [];
    return answers.find(cname => {
        if (cname.type !== 'CNAME' || normalizeDnsName(cname.name) !== name) return false;
        const owner = normalizeDnsName(cname.name);
        const target = normalizeDnsName(cname.data);
        return !answers.some(record => {
            if (record.type !== 'DNAME') return false;
            const dnameOwner = normalizeDnsName(record.name);
            if (owner === dnameOwner || !isSubdomainOrEqual(owner, dnameOwner)) return false;
            const ownerPrefix = owner.slice(0, -(dnameOwner.length + 1));
            return target === normalizeDnsName(`${ownerPrefix}.${normalizeDnsName(record.data)}`);
        });
    }) || null;
}

async function checkZoneApexCnames(zoneApex, traceLog, dnsResponseCache, dependencies, parentLogId) {
    const queryUDP = createQueryFunction(dependencies);
    const skippedStatuses = new Set([
        'ADDRESS_LIMIT_EXCEEDED',
        'LAME_DELEGATION_NO_NS_IP_ADDRESS',
        'LAME_DELEGATION_NON_PUBLIC_ADDRESS'
    ]);
    const childServers = getChildServerLogs(traceLog).filter(log =>
        !skippedStatuses.has(log.status) &&
        !(log.status === 'QUERY_LIMIT_EXCEEDED' && log.childNsRrset === null)
    );
    const checks = await Promise.all(childServers.map(async log => ({
        log,
        response: await queryUDP(zoneApex, log.server, dnsResponseCache, 'CNAME')
    })));

    const logs = [];
    for (const { log, response } of checks) {
        const cname = findAuthoritativeCname(response, zoneApex) || log.apexCname;
        log.apexCname = cname || null;
        log.apexCnameCheckComplete = !response.error &&
            (response.rcode === undefined || response.rcode === 'NOERROR') &&
            (response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0 &&
            (response.answers || []).length === 0 &&
            !(response.authorities || []).some(record =>
                record.type === 'SOA' && normalizeDnsName(record.name) !== zoneApex);
        const base = {
            server: log.server,
            parent: null,
            parentLogId,
            qname: zoneApex,
            nsMatch: null,
            glueMatches: null
        };
        const isAuthoritative = (response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0;
        const usableResponse = !response.error && (response.rcode === undefined || response.rcode === 'NOERROR') && isAuthoritative;
        if (cname) {
            const records = usableResponse ? [...(response.answers || []), ...(response.authorities || [])] : [];
            const soaMatch = log.soaMatch;
            const logHasApexSoa = !!soaMatch?.record &&
                soaMatch.ownerMatch === true &&
                normalizeDnsName(soaMatch.zone || '') === zoneApex &&
                normalizeDnsName(soaMatch.record.owner || '') === zoneApex;
            logs.push({
                ...base,
                status: 'APEX_CNAME_FOUND',
                serverIp: log.server,
                cnameOwner: normalizeDnsName(cname.name),
                cnameTarget: normalizeDnsName(cname.data),
                cnameWithNs: records.some(record => record.type === 'NS' && normalizeDnsName(record.name) === zoneApex) ||
                    (Array.isArray(log.childNsRrset) && log.childNsRrset.length > 0),
                cnameWithSoa: records.some(record => record.type === 'SOA' && normalizeDnsName(record.name) === zoneApex) || logHasApexSoa,
                detail: `検査対象 ${zoneApex} の CNAME (${normalizeDnsName(cname.name)} -> ${normalizeDnsName(cname.data)}) を権威応答で検出しました。 (${log.server})`
            });
        }
        if (response.error) {
            const status = response.error === 'QUERY_LIMIT_EXCEEDED' ? 'QUERY_LIMIT_EXCEEDED' : 'NETWORK_ERROR';
            logs.push({
                ...base,
                status,
                detail: `ゾーン頂点の CNAME 追加確認中のエラー (${log.server}, qname: ${zoneApex}, qtype: CNAME): ${response.error}${response.detail ? ` - ${response.detail}` : ''}`
            });
            continue;
        }
        if ((response.rcode !== undefined && response.rcode !== 'NOERROR') || !isAuthoritative) {
            logs.push({
                ...base,
                status: 'UNEXPECTED_RESPONSE',
                detail: `予期しない DNS 応答です (${log.server}, qname: ${zoneApex}, qtype: CNAME, rcode: ${response.rcode || 'NOERROR'}, AA: ${isAuthoritative})。`
            });
        }
    }
    return logs;
}

function summarizeChildNsRrsets(traceLog, childOnlyNs = [], invalidNsNames = []) {
    const childServerLogs = traceLog.filter(log => Object.hasOwn(log, 'childNsRrset'));
    if (childServerLogs.length === 0) return null;
    const uniqueChildServerLogs = getChildServerLogs(traceLog);

    const comparison = summarizeNsRrsets(uniqueChildServerLogs.map(log => ({
        server: log.server,
        serverName: log.serverName,
        childOnly: log.childOnly === true,
        nsRrset: log.childNsRrset,
        error: log.childNsRrset === null ? log.status : '',
        detail: log.childNsRrset === null ? log.detail : ''
    })));
    const groups = comparison.groups.map(group => new Set(group.nsNames));
    const differingNsNames = [...new Set(comparison.groups.flatMap(group => group.nsNames))]
        .filter(nsName => comparison.missingServers.length > 0 ||
            (groups.length > 1 && groups.some(group => group.has(nsName)) &&
                groups.some(group => !group.has(nsName))));

    comparison.differingNsNames = differingNsNames;
    comparison.childOnlyNs = childOnlyNs;
    comparison.invalidNsNames = invalidNsNames;
    for (const log of childServerLogs) {
        if (Array.isArray(log.childNsRrset)) {
            log.childNsInfo = {
                nsRrset: log.childNsRrset,
                differingNsNames,
                comparisonStatus: comparison.status
            };
        }
    }

    return comparison;
}

function summarizeParentChildNsMatches(traceLog, unavailableServers = []) {
    const resultsByServer = new Map();
    const groups = new Map();
    traceLog.filter(log => log.nsMatch).forEach(log => {
        resultsByServer.set(log.server, (resultsByServer.get(log.server) ?? true) && log.nsMatch.success);
        const { parentNs, childNs } = log.nsMatch;
        const combinedParentDelegations = log.childOnly === true;
        const key = JSON.stringify([parentNs, childNs, combinedParentDelegations]);
        if (!groups.has(key)) {
            groups.set(key, { parentNs, childNs, combinedParentDelegations, parentServers: [], childServers: [] });
        }
        const group = groups.get(key);
        if (log.parent && !group.parentServers.some(server => server.server === log.parent)) {
            const parent = traceLog.find(entry => entry.server === log.parent && entry.parent === null);
            group.parentServers.push({ server: log.parent, serverName: parent?.serverName || '' });
        }
        if (!group.childServers.some(server => server.server === log.server)) {
            group.childServers.push({ server: log.server, serverName: log.serverName || '' });
        }
    });
    if (resultsByServer.size === 0) return null;

    const matchingServerCount = [...resultsByServer.values()].filter(Boolean).length;
    const unconfirmedServers = [...getChildServerLogs(traceLog), ...unavailableServers]
        .filter(server => !resultsByServer.has(server.server))
        .map(server => ({ server: server.server, serverName: server.serverName || '' }));
    return {
        checkedServerCount: resultsByServer.size,
        matchingServerCount,
        mismatchingServerCount: resultsByServer.size - matchingServerCount,
        groups: [...groups.values()],
        unconfirmedServers: [...new Map(unconfirmedServers.map(server => [server.server, server])).values()]
    };
}

function summarizeChildSoa(traceLog) {
    const logs = getChildServerLogs(traceLog);
    if (logs.length === 0) return null;

    const groupsByRecord = new Map();
    const unavailableServers = [];
    for (const log of logs) {
        const { soaMatch } = log;
        const server = {
            server: log.server, serverName: log.serverName || '',
            ...(log.childOnly ? { childOnly: true } : {})
        };
        if (soaMatch?.record && soaMatch.ownerMatch !== false) {
            const key = JSON.stringify(soaMatch.record);
            if (!groupsByRecord.has(key)) groupsByRecord.set(key, { record: soaMatch.record, complete: isSoaMatchComplete(soaMatch), servers: [] });
            groupsByRecord.get(key).servers.push(server);
        } else {
            unavailableServers.push({
                ...server,
                error: soaMatch?.failure?.status || log.status,
                detail: soaMatch?.failure?.detail || log.detail || ''
            });
        }
    }

    const status = logs.map(log => log.soaMatch?.comparisonStatus).find(Boolean) || 'INCOMPLETE';
    return {
        status,
        queriedServerCount: logs.length,
        respondingServerCount: logs.length - unavailableServers.length,
        groups: [...groupsByRecord.values()],
        unavailableServers
    };
}

// NS レコードの値はホスト名でなければならず、IP アドレスと同じ形式の名前は使えない (RFC 1035 §3.3.11, RFC 1123 §2.1)。
function isIpAddressLikeNsName(nsName) {
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(nsName) || nsName.includes(':');
}

// 子の権威サーバーが返した NS のうち、親の委任にない NS 名のサーバーにも NS と SOA を問い合わせる。
// IP アドレス形式の NS 名は RFC 違反なので問い合わせず、委任追跡ログに違反として残す。
async function traceChildOnlyServers(zoneApex, traceLog, parentNsComparison, dnsResponseCache, dependencies, allowAdditionalServers = true) {
    const childLogs = getChildServerLogs(traceLog);
    const parentNsNames = new Set([
        ...(parentNsComparison?.groups || []).flatMap(group => group.nsNames),
        ...childLogs.flatMap(log => log.nsMatch?.parentNs || [])
    ].map(normalizeDnsName));
    const childNsNames = [...new Set(childLogs
        .flatMap(log => Array.isArray(log.childNsRrset) ? log.childNsRrset : [])
        .map(normalizeDnsName))].sort();
    const invalidNsNames = childNsNames.filter(isIpAddressLikeNsName);
    const invalidLogs = invalidNsNames.map(nsName => ({
        server: nsName,
        parent: null,
        status: 'LAME_DELEGATION_INVALID_NS_NAME',
        detail: `子の権威サーバーが返した NS レコードの値 (${nsName}) が IP アドレスの形式です。NS レコードにはホスト名を指定する必要があるため RFC 違反です。問い合わせ対象から除外しました。`,
        nsMatch: null,
        glueMatches: null,
        childOnly: parentNsNames.size > 0
    }));
    const childOnlyNames = childNsNames
        .filter(nsName => !parentNsNames.has(nsName) && !invalidNsNames.includes(nsName));
    if (!allowAdditionalServers || parentNsNames.size === 0 || childOnlyNames.length === 0) {
        return { logs: invalidLogs, childOnlyNs: [], invalidNsNames };
    }

    const resolveIPs = dependencies.resolveServerIPs || resolveServerIPs;
    const resolverDependencies = createResolverDependencies(dependencies, dnsResponseCache, createQueryFunction(dependencies));
    const targetNames = childOnlyNames.slice(0, MAX_CHILD_ONLY_NS_NAMES);
    const logs = [...invalidLogs];
    const skippedNsNames = childOnlyNames.slice(MAX_CHILD_ONLY_NS_NAMES);
    const childOnlyNs = skippedNsNames.map(nsName => ({ nsName, ips: [], skipped: true }));
    const queriedIPs = new Set(childLogs.map(log => log.server));
    const serverNameMap = {};
    // 問い合わせできなかった子のみのサーバーは、NS・SOA の比較に含めて不完全として扱う
    const unavailableLog = (server, serverName, status, detail) => ({
        server,
        ...(serverName ? { serverName } : {}),
        parent: null,
        status,
        detail,
        nsMatch: null,
        glueMatches: null,
        soaMatch: { success: false, zone: normalizeDnsName(zoneApex), record: null },
        childNsRrset: null,
        childOnly: true
    });

    for (const nsName of skippedNsNames) {
        logs.push(unavailableLog(nsName, '', 'ADDRESS_LIMIT_EXCEEDED',
            `追加で問い合わせる NS 名の上限 (${MAX_CHILD_ONLY_NS_NAMES}) を超えたため、${nsName} には問い合わせていません。`));
    }

    const resolutions = await Promise.all(targetNames.map(nsName =>
        resolveNsAddress(nsName, resolveIPs, resolverDependencies)));
    for (const { resolvedIps, ...diagnostics } of resolutions) {
        const { nsName } = diagnostics;
        const ips = [...(resolvedIps || [])].sort();
        childOnlyNs.push({ ...diagnostics, ips });
        if (ips.length === 0) {
            logs.push(isQueryBudgetExhausted(dependencies)
                ? unavailableLog(nsName, '', 'QUERY_LIMIT_EXCEEDED',
                    `DNS メッセージ送信数の上限に達したため、子のみの NS (${nsName}) の IP アドレスを取得できません。`)
                : unavailableLog(nsName, '', 'LAME_DELEGATION_NO_NS_IP_ADDRESS',
                    `子の権威サーバーだけが返す NS レコード (${nsName}) の IP アドレスを取得できないため、問い合わせできません。`));
        }
        for (const ip of ips) {
            if (!queriedIPs.has(ip) && !serverNameMap[ip]) serverNameMap[ip] = nsName;
        }
    }

    const { allowed, blocked, truncated } = selectServerIPs(Object.keys(serverNameMap), dependencies);
    for (const ip of blocked) {
        logs.push(unavailableLog(ip, serverNameMap[ip], 'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
            `子の権威サーバーだけが返す NS の IP アドレス (${ip}) はグローバルユニキャストアドレスではないため、問い合わせを行いません。`));
    }
    for (const ip of truncated) {
        logs.push(unavailableLog(ip, serverNameMap[ip], 'ADDRESS_LIMIT_EXCEEDED',
            `NS の IP アドレスが上限 (${MAX_NS_ADDRESSES_PER_REFERRAL}) を超えたため、${ip} には問い合わせていません。`));
    }
    if (isQueryBudgetExhausted(dependencies)) {
        for (const ip of allowed) {
            logs.push(unavailableLog(ip, serverNameMap[ip], 'QUERY_LIMIT_EXCEEDED',
                `DNS メッセージ送信数の上限に達したため、${ip} には問い合わせていません。`));
        }
    } else if (allowed.length > 0) {
        const traced = await traceDomain(zoneApex, allowed, dnsResponseCache, null, 2, [...parentNsNames].sort(), {}, dependencies, serverNameMap, zoneApex, []);
        for (const log of traced) {
            if (Object.hasOwn(log, 'childNsRrset')) log.childOnly = true;
        }
        logs.push(...traced);
    }

    return { logs, childOnlyNs: childOnlyNs.sort((a, b) => a.nsName.localeCompare(b.nsName)), invalidNsNames };
}

function getSoaRecordData(record) {
    const data = record.data || {};
    return {
        owner: normalizeDnsName(record.name),
        mname: normalizeDnsName(data.mname),
        rname: data.rname !== '.' ? normalizeDnsName(data.rname) : data.rname,
        serial: data.serial ?? null,
        refresh: data.refresh ?? null,
        retry: data.retry ?? null,
        expire: data.expire ?? null,
        minimum: data.minimum ?? null,
        ttl: record.ttl ?? null
    };
}

// 比較できる SOA は、レコードの全項目が揃っていて、Owner がゾーン名と一致するもの。
function isSoaMatchComplete({ record, ownerMatch }) {
    return !!record &&
        ownerMatch !== false &&
        ['mname', 'rname', 'serial', 'refresh', 'retry', 'expire', 'minimum', 'ttl']
            .every(field => record[field] !== null && record[field] !== '');
}

function summarizeSoaResponses(logs) {
    const soaLogs = logs.filter(log => log.soaMatch?.zone);
    if (soaLogs.length === 0) return;

    // Owner 不一致のレコードは表示用に保持しているだけなので、比較対象から除外する
    const completeLogs = soaLogs.filter(({ soaMatch }) => isSoaMatchComplete(soaMatch));
    const recordsMismatch = completeLogs.length > 1 && completeLogs.some(({ soaMatch }) =>
        JSON.stringify(soaMatch.record) !== JSON.stringify(completeLogs[0].soaMatch.record)
    );
    const hasIncompleteData = completeLogs.length !== logs.length;
    const comparisonStatus = logs.length < 2
        ? 'SINGLE_SERVER'
        : recordsMismatch
            ? hasIncompleteData ? 'MISMATCH_INCOMPLETE' : 'MISMATCH'
            : hasIncompleteData ? 'INCOMPLETE' : 'MATCH';

    for (const log of soaLogs) {
        const { soaMatch } = log;
        soaMatch.comparisonStatus = comparisonStatus;
        soaMatch.comparedCount = completeLogs.length;
        soaMatch.totalCount = logs.length;

        if (comparisonStatus === 'MISMATCH' || comparisonStatus === 'MISMATCH_INCOMPLETE') {
            soaMatch.success = false;
            if (log.status === 'SUCCESS' || log.status === 'GLUE_COMPARISON_INCOMPLETE') {
                log.status = 'LAME_DELEGATION_SOA_MISMATCH';
                log.detail = '権威サーバー間で SOA 内容（シリアル番号と TTL を含む）が一致しません。';
            }
        } else if (comparisonStatus === 'INCOMPLETE') {
            soaMatch.success = false;
            if (soaMatch.record && !completeLogs.includes(log) && log.status === 'SUCCESS') {
                log.status = 'SOA_COMPARISON_INCOMPLETE';
                log.detail = 'SOA データが不完全なため、権威サーバー間で比較できません。';
            }
        }
    }
}

function buildAddressSelectionNotes(blockedServerIPs, truncatedServerIPs, serverNameMap) {
    const formatIPs = ips => ips.map(ip => serverNameMap[ip] ? `${serverNameMap[ip]}: ${ip}` : ip).join(', ');
    const notes = [];
    if (blockedServerIPs.length > 0) {
        notes.push(`[${formatIPs(blockedServerIPs)}] はグローバルユニキャストアドレスではないため、問い合わせを行いません。`);
    }
    if (truncatedServerIPs.length > 0) {
        notes.push(`NS の IP アドレスが上限 (${MAX_NS_ADDRESSES_PER_REFERRAL}) を超えたため、[${formatIPs(truncatedServerIPs)}] は追跡しません。`);
    }
    return notes.length > 0 ? { addressSelectionNotes: notes } : {};
}

async function compareAuthoritativeGlue(nsName, serverIp, glueIPs, dnsResponseCache, queryUDP) {
    const parentIps = [...new Set(glueIPs)].sort();
    const records = await Promise.all(['A', 'AAAA'].map(async type => {
        const expected = parentIps.filter(ip => isIPv6(ip) === (type === 'AAAA'));
        const response = await queryUDP(nsName, serverIp, dnsResponseCache, type);
        const error = response.error ||
            (response.rcode && !['NOERROR', 'NXDOMAIN'].includes(response.rcode) ? response.rcode : '') ||
            ((response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) === 0 ? 'NON_AUTHORITATIVE' : '');
        if (error) return { type, parentIps: expected, childIps: null, status: 'INCOMPLETE', error };

        const actual = response.rcode === 'NXDOMAIN' ? [] : [...new Set((response.answers || [])
            .filter(record => record.type === type && normalizeDnsName(record.name) === nsName)
            .map(record => record.data))].sort();
        const matches = actual.length === expected.length && actual.every((ip, index) => ip === expected[index]);
        const negative = actual.length === 0 ? (response.rcode === 'NXDOMAIN' ? 'NXDOMAIN' : 'NODATA') : null;
        return { type, parentIps: expected, childIps: actual, status: matches ? 'MATCH' : 'MISMATCH', negative };
    }));
    const incomplete = records.some(record => record.status === 'INCOMPLETE');
    const mismatch = records.some(record => record.status === 'MISMATCH');
    const status = mismatch ? (incomplete ? 'MISMATCH_INCOMPLETE' : 'MISMATCH') : (incomplete ? 'INCOMPLETE' : 'MATCH');
    return {
        nsName, parentIps, records, status, success: status === 'MATCH',
        childIps: records.every(record => record.childIps === null) ? null : records.flatMap(record => record.childIps || []).sort()
    };
}

function getMinimizedQnames(domainName) {
    const labels = normalizeDnsName(domainName).split('.');
    return labels.map((_, index) => labels.slice(index).join('.')).reverse();
}

function usesDefaultTransport(dependencies) {
    return !dependencies.queryDirectlyUDP || dependencies.queryDirectlyUDP === queryDirectlyUDP;
}

function getServerAddressPolicy(dependencies) {
    if (typeof dependencies.isAllowedServerIP === 'function') return dependencies.isAllowedServerIP;
    // 宛先制限は実ネットワークへ送信する既定トランスポートに適用する (テスト用モック等は対象外)。
    return dependencies.queryDirectlyUDP ? () => true : isPublicServerIP;
}

function createQueryFunction(dependencies, transport = 'udp') {
    const query = transport === 'tcp'
        ? dependencies.queryDirectlyTCP || queryDirectlyTCP
        : dependencies.queryDirectlyUDP || queryDirectlyUDP;
    const isAllowedServerIP = getServerAddressPolicy(dependencies);
    const budget = dependencies.queryBudget;
    return (name, serverIp, cache, qType, options) => {
        // dns-self-resolver も同じ判定を行うが、差し替えられた問い合わせ関数にも送信させないためにここで拒否する。
        if (!isAllowedServerIP(serverIp)) {
            return Promise.resolve({
                error: 'BLOCKED_ADDRESS', domain: name, serverIp, qType, retryable: false,
                detail: `${serverIp} はグローバルユニキャストアドレスではないため、問い合わせを行いません。`
            });
        }
        return Promise.resolve(query(name, serverIp, cache, qType, {
            // queryDirectlyUDP と同じく boolean (useEdns) も受け付ける。オプションを追加するため、ここでオブジェクトに直す。
            ...(typeof options === 'boolean' ? { useEdns: options } : options),
            isAllowedServerIP,
            ...(budget ? { queryBudget: budget } : {}),
            ...(dependencies.signal ? { signal: dependencies.signal } : {})
        })).then(response => response?.error === 'QUERY_LIMIT_EXCEEDED' ? {
            ...response,
            detail: `1 回の検査で送信できる DNS メッセージ数の上限 (${MAX_QUERIES_PER_TRACE}) に達しました。`
        } : response);
    };
}

function isQueryBudgetExhausted(dependencies) {
    return dependencies.queryBudget?.exhausted === true;
}

function createResolverDependencies(dependencies, dnsResponseCache, queryUDP) {
    return {
        ...dependencies, dnsResponseCache, queryDirectlyUDP: queryUDP,
        isAllowedServerIP: getServerAddressPolicy(dependencies),
        includeBlockedAddresses: true,
        // queryUDP は呼び出しごとに作るラッパーのため、実通信の場合は NS アドレスキャッシュの共有範囲を明示する。
        ...(usesDefaultTransport(dependencies) ? { cacheScope: 'dns-delegation-check' } : {})
    };
}

async function resolveNsAddress(nsName, resolveIPs, dependencies) {
    const { nsAddressCache, signal } = dependencies;
    const cached = nsAddressCache && getCacheEntry(nsAddressCache, nsName);
    if (cached && !signal?.aborted) return cached;
    if (isQueryBudgetExhausted(dependencies)) return { nsName, resolvedIps: null, status: 'SKIPPED' };

    const evidence = new Map();
    const families = new Map(['A', 'AAAA'].map(type => [type, { name: nsName, complete: false }]));
    const startedAt = Date.now();
    let ttlMs = NAMESERVER_IP_CACHE_TTL;
    const trackTtl = (response, ...ttls) => {
        if (response.isCached || ttls.some(ttl => !Number.isFinite(ttl) || ttl < 0)) ttlMs = 0;
        else ttlMs = Math.min(ttlMs, ...ttls.map(ttl => ttl * 1000));
    };
    const options = {
        ...dependencies,
        // アドレスだけのキャッシュは診断の根拠を保持しないため、診断結果をアドレスと一緒に再利用する。
        cacheScope: undefined,
        queryDirectlyUDP: async (name, ip, cache, type, options) => {
            const response = await dependencies.queryDirectlyUDP(name, ip, cache, type, options);
            const family = families.get(type);
            const qname = normalizeDnsName(name);
            if (!family || family.complete || family.name !== qname || !response || response.error ||
                !['NOERROR', 'NXDOMAIN'].includes(response.rcode ?? 'NOERROR')) return response;

            const answers = response.answers || [];
            const exact = answers.filter(record => normalizeDnsName(record.name) === qname);
            const addresses = exact.filter(record => record.type === type);
            const alias = exact.find(record => record.type === 'CNAME');
            if (addresses.length > 0) {
                family.complete = true;
                trackTtl(response, ...addresses.map(record => record.ttl));
                if (qname === nsName) evidence.set(type, { status: 'RESOLVED' });
            } else if (alias) {
                const target = normalizeDnsName(alias.data);
                if (qname === nsName) evidence.set(type, { status: 'CNAME', target });
                family.name = target;
                trackTtl(response, alias.ttl);
            } else if (answers.length === 0 && (response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024))) {
                const soa = (response.authorities || []).find(record =>
                    record.type === 'SOA' && isSubdomainOrEqual(qname, record.name));
                family.complete = true;
                ttlMs = Math.min(ttlMs, NAMESERVER_NEGATIVE_CACHE_TTL);
                trackTtl(response, soa?.ttl, soa?.data?.minimum);
                // NXDOMAIN では、否定応答の根拠となったゾーン名も残す。登録状態は推定しない。
                if (qname === nsName) evidence.set(type, response.rcode === 'NXDOMAIN'
                    ? { status: 'NXDOMAIN', zone: soa ? normalizeDnsName(soa.name) : '' }
                    : { status: 'NODATA' });
            }
            return response;
        }
    };
    const { addresses, circularDependencies } = resolveIPs === resolveServerIPs
        ? await resolveServerIPsDetailed(nsName, options)
        : { addresses: await resolveIPs(nsName, options), circularDependencies: [] };
    const resolvedIps = [...new Set((addresses || []).filter(Boolean))];
    const results = [...evidence.values()];
    const alias = results.find(result => result.status === 'CNAME' && result.target);
    const status = alias ? 'CNAME' : resolvedIps.length > 0 ? 'RESOLVED'
        : results.length === 2 && results.every(result => result.status === 'NODATA') ? 'NODATA'
            : results.length > 0 && results.every(result => result.status === 'NXDOMAIN') ? 'NXDOMAIN'
                : 'FAILED';
    const nxdomainZone = status === 'NXDOMAIN' ? results.map(result => result.zone).find(Boolean) : '';
    const result = {
        nsName, resolvedIps, status,
        ...(alias ? { canonicalName: alias.target } : {}),
        ...(nxdomainZone ? { nxdomainZone } : {}),
        ...(circularDependencies.length > 0 ? { circularDependencies } : {})
    };
    const remainingTtl = ttlMs - (Date.now() - startedAt);
    if (nsAddressCache && remainingTtl > 0 && !signal?.aborted && !isQueryBudgetExhausted(dependencies) &&
        circularDependencies.length === 0 && status !== 'FAILED' && [...families.values()].every(family => family.complete)) {
        setCacheEntry(nsAddressCache, nsName, result, remainingTtl);
    }
    return result;
}

// 宛先として許可されない NS アドレスを除外し、1 referral あたりの追跡数を制限する。
function selectServerIPs(ips, dependencies) {
    const isAllowedServerIP = getServerAddressPolicy(dependencies);
    const uniqueIPs = [...new Set(ips)];
    const blocked = uniqueIPs.filter(ip => !isAllowedServerIP(ip));
    const allowed = uniqueIPs.filter(ip => isAllowedServerIP(ip));
    return {
        allowed: allowed.slice(0, MAX_NS_ADDRESSES_PER_REFERRAL),
        blocked,
        truncated: allowed.slice(MAX_NS_ADDRESSES_PER_REFERRAL)
    };
}

// 委任追跡で使う委任の内容 (NS 名と in-domain glue)。内容が同じ委任は、1 回だけ追跡すれば足りる。
function getReferralKey(nsNames, glueRecords) {
    return JSON.stringify([
        [...new Set(nsNames.map(normalizeDnsName))].sort(),
        [...new Set(glueRecords.map(record => `${normalizeDnsName(record.name)} ${record.data}`))].sort()
    ]);
}

// 委任を最初に返したサーバーを先頭にして、委任の内容ごとに 1 台ずつ親サーバーを選ぶ。
function selectReferralRepresentatives(parentGlueInfos, firstServerIp) {
    const infos = [
        parentGlueInfos.find(info => info.server === firstServerIp),
        ...parentGlueInfos.filter(info => info.server !== firstServerIp)
    ].filter(Boolean);
    const representatives = new Map();
    for (const info of infos) {
        if (info.error || !info.nsRrset?.length) continue;
        const key = getReferralKey(info.nsRrset, info.records.filter(record => record.classification === 'in-domain'));
        if (!representatives.has(key)) representatives.set(key, info.server);
    }
    return representatives.size > 0 ? [...representatives.values()] : [firstServerIp];
}

async function getZoneApex(domainName, dnsResponseCache, dependencies = {}) {
    const resolveIPs = dependencies.resolveServerIPs || resolveServerIPs;
    const queryUDP = createQueryFunction(dependencies);
    const resolverDependencies = createResolverDependencies(dependencies, dnsResponseCache, queryUDP);
    let currentNs = 'a.root-servers.net';
    let currentZone = '';
    let currentServerIPs = await resolveIPs(currentNs, resolverDependencies);
    let currentServerNameMap = Object.fromEntries((currentServerIPs || []).map(serverIp => [serverIp, currentNs]));
    let parentNs = '';
    let parentServerIPs = [];
    let parentServerNameMap = {};
    let parentZone = '';
    let parentGlueInfos = [];
    let parentNsComparison = null;
    let zoneApex = '';
    let hasCnameOrDname = false;
    let hasAddressRecordWithoutDelegation = false;
    let hasNoDelegationForQname = false;
    let hasZoneApexLookupFailure = false;
    let explorationLogs = [];
    let lastDelegatedZone = '';
    let lastDelegatedOrder = -1;
    let lastColocatedDelegation = null;
    let colocatedParentLogId = null;
    let apexCheckParentLogId = null;
    // 探索中の名前。各ログに qname として付け、画面で探索の流れを示すのに使う。
    let currentQname = null;

    const pushExplorationLog = (status, detail, server = currentNs, parent = parentNs || null, extra = {}) => {
        const logEntry = {
            id: `zone-apex-${explorationLogs.length}`,
            server,
            parent,
            status,
            detail,
            qname: currentQname,
            nsMatch: null,
            glueMatches: null,
            ...extra
        };
        explorationLogs.push(logEntry);
        return logEntry;
    };

    const logExplorationError = (res, qname, qType, serverIp, parent, parentLogId) => {
        if (res.error) {
            const status = res.error === 'QUERY_LIMIT_EXCEEDED' ? 'QUERY_LIMIT_EXCEEDED' : 'NETWORK_ERROR';
            pushExplorationLog(status, `ゾーン頂点探索中のエラー (${serverIp}, qname: ${qname}, qtype: ${qType}): ${res.error}${res.detail ? ' - ' + res.detail : ''}`, currentNs, parent, { parentLogId });
            return true;
        }
        if (res.rcode !== undefined && res.rcode !== 'NOERROR' && res.rcode !== 'NXDOMAIN') {
            pushExplorationLog('UNEXPECTED_RESPONSE', `予期しない DNS 応答です (${serverIp}, qname: ${qname}, qtype: ${qType}, rcode: ${res.rcode}, AA: ${(res.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0})。`, currentNs, parent, { parentLogId });
            return true;
        }
        return false;
    };

    const queryExplorationNs = async (qname, parent, parentLogId, probeSoa = true) => {
        const responses = await Promise.all(currentServerIPs.map(async serverIp => ({
            serverIp, res: await queryUDP(qname, serverIp, dnsResponseCache, 'NS')
        })));
        const results = [];
        for (const { serverIp, res } of responses) {
            if (logExplorationError(res, qname, 'NS', serverIp, parent, parentLogId)) continue;
            const answers = res.answers || [];
            const authorities = res.authorities || [];
            const isAuthoritative = (res.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0;
            const validNsRecords = authorities.filter(r => r.type === 'NS' && isValidReferral(
                r.name, currentZone, qname, { queryNamePolicy: 'exact', requireBelowServerZone: false }
            ));
            const hasApexNs = isAuthoritative && answers.some(r => r.type === 'NS' && normalizeDnsName(r.name) === qname);
            const cnameRecord = answers.find(r => r.type === 'CNAME' && normalizeDnsName(r.name) === qname)
                || answers.find(r => r.type === 'CNAME');
            const dnameRecord = answers.find(r => r.type === 'DNAME');
            results.push({
                serverIp, res, answers, isAuthoritative, validNsRecords, hasApexNs, cnameRecord, dnameRecord,
                hasApexSoa: false
            });
        }

        const hasNs = results.some(result => result.validNsRecords.length || result.hasApexNs);
        const isApexSoa = (res, records) =>
            (res.rcode === undefined || res.rcode === 'NOERROR') &&
            (res.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0 &&
            records.some(record => record.type === 'SOA' && normalizeDnsName(record.name) === qname);
        for (const result of results) {
            result.hasApexSoa = isApexSoa(result.res, [...(result.res.answers || []), ...(result.res.authorities || [])]);
        }
        const hasCname = results.some(result => result.cnameRecord && !result.dnameRecord);
        let hasSoa = hasCname && results.some(({ res }) => isApexSoa(res, [...(res.answers || []), ...(res.authorities || [])]));
        if (probeSoa && !hasNs && !hasSoa && hasCname) {
            const soaResponses = await Promise.all(results.map(async ({ serverIp }) => ({
                serverIp, res: await queryUDP(qname, serverIp, dnsResponseCache, 'SOA')
            })));
            for (const { serverIp, res } of soaResponses) {
                if (logExplorationError(res, qname, 'SOA', serverIp, parent, parentLogId)) continue;
                const result = results.find(item => item.serverIp === serverIp);
                if (result) result.soaCname = findAuthoritativeCname(res, qname);
                if (isApexSoa(res, res.answers || [])) {
                    hasSoa = true;
                    if (result) result.hasApexSoa = true;
                }
            }
        }
        return { serverResponses: responses, results, hasNs, hasSoa };
    };

    const logContinuingCname = (cnameRecord, serverIp, parent, parentLogId, hasApexNs, hasApexSoa, isAuthoritative) => {
        const cnameOwner = normalizeDnsName(cnameRecord.name);
        const cnameTarget = normalizeDnsName(cnameRecord.data);
        pushExplorationLog(
            'CNAME_OBSERVED',
            `CNAME (${cnameOwner} -> ${cnameTarget}) を検出しました。参照先は追跡せず、探索を続けます。 (${serverIp})`,
            currentNs, parent, {
                parentLogId, cnameOwner, cnameTarget, serverIp, authoritative: isAuthoritative,
                cnameWithNs: cnameOwner === currentQname && hasApexNs,
                cnameWithSoa: cnameOwner === currentQname && hasApexSoa
            }
        );
    };

    const minimizedQnames = getMinimizedQnames(domainName);
    let qnameIndex = 0;
    let parentDelegationUnavailable = false;

    // ラベルを右から一つずつ増やし、親ゾーンから各ゾーンカットを取得する。
    while (qnameIndex < minimizedQnames.length && currentServerIPs?.length) {
        const qname = minimizedQnames[qnameIndex];
        currentQname = qname;
        // 親子同居では currentNs と parentNs が同じになるため、自己参照のツリーを作らない。
        const currentParent = parentNs && parentNs !== currentNs ? parentNs : null;
        const currentParentLogId = parentNs === currentNs ? colocatedParentLogId : null;
        let delegation = null;
        let decisiveResponse = false;
        const authoritativeResponses = [];
        const referralResponses = [];
        const { serverResponses, results, hasNs, hasSoa } = await queryExplorationNs(qname, currentParent, currentParentLogId);
        const canContinueCname = hasNs || hasSoa || !!lastDelegatedZone || !!lastColocatedDelegation ||
            qnameIndex < minimizedQnames.length - 1;
        for (const { serverIp, res, answers, isAuthoritative, validNsRecords, hasApexNs, hasApexSoa, cnameRecord, dnameRecord, soaCname } of results) {
            const continueWithCname = cnameRecord && !dnameRecord && canContinueCname;
            if (continueWithCname) {
                logContinuingCname(cnameRecord, serverIp, currentParent, currentParentLogId, hasApexNs, hasApexSoa, isAuthoritative);
            }
            if (soaCname && canContinueCname &&
                !(continueWithCname && isAuthoritative &&
                    normalizeDnsName(cnameRecord.name) === normalizeDnsName(soaCname.name) &&
                    normalizeDnsName(cnameRecord.data) === normalizeDnsName(soaCname.data))) {
                logContinuingCname(soaCname, serverIp, currentParent, currentParentLogId, hasApexNs, hasApexSoa, true);
            }
            if (!continueWithCname && (cnameRecord || dnameRecord)) {
                if (decisiveResponse) continue;
                const detail = cnameRecord
                    ? `入力名は CNAME (${normalizeDnsName(cnameRecord.name)} -> ${normalizeDnsName(cnameRecord.data)}) です。CNAME の参照先は追跡せず、委任の検査を終了します。 (${serverIp})`
                    : `回答に DNAME が含まれており、ゾーン頂点を確定できませんでした。 (${serverIp})`;
                pushExplorationLog(
                    cnameRecord ? 'CNAME_FOUND' : 'DNAME_FOUND', detail, currentNs, currentParent,
                    {
                        parentLogId: currentParentLogId,
                        ...(cnameRecord ? {
                            cnameOwner: normalizeDnsName(cnameRecord.name),
                            cnameTarget: normalizeDnsName(cnameRecord.data)
                        } : {})
                    }
                );
                hasCnameOrDname = true;
                decisiveResponse = true;
                continue;
            }

            if (validNsRecords.length > 0) {
                const referralResponse = { nsRecords: validNsRecords, additionals: res.additionals || [], serverIp, nextZone: qname };
                referralResponses.push(referralResponse);
                if (!decisiveResponse) {
                    delegation = referralResponse;
                    decisiveResponse = true;
                }
                continue;
            }

            if (cnameRecord && !hasApexNs) continue;
            const addressRecord = !cnameRecord && answers.find(record =>
                (record.type === 'A' || record.type === 'AAAA') && normalizeDnsName(record.name) === qname
            );
            if (addressRecord && !hasNs && !hasSoa) {
                if (decisiveResponse) continue;
                pushExplorationLog(
                    'ADDRESS_RECORD_FOUND',
                    `${qname} は ${addressRecord.type} レコードを持つホスト名であり、AUTHORITY SECTION に下位ゾーンへの委任 NS レコードがありません。ゾーン名を指定して委任状態を確認してください。 (${serverIp})`,
                    currentNs,
                    currentParent,
                    { parentLogId: currentParentLogId }
                );
                hasAddressRecordWithoutDelegation = true;
                decisiveResponse = true;
                continue;
            }

            if (isAuthoritative) {
                if (decisiveResponse) continue;
                authoritativeResponses.push({ serverIp, hasApexNs });
                pushExplorationLog('AUTHORITATIVE_NO_DELEGATION', `${qname} に対して ${currentNs} は権威応答を返し、下位ゾーンへの委任はありません。 (${serverIp})`, currentNs, currentParent, { parentLogId: currentParentLogId });
                continue;
            }

            pushExplorationLog('UNEXPECTED_RESPONSE', `委任情報を特定できない応答です (${serverIp}, qname: ${qname}, rcode: ${res.rcode}, AA: ${isAuthoritative})。`, currentNs, currentParent, { parentLogId: currentParentLogId });
        }

        if (zoneApex || hasCnameOrDname || hasNoDelegationForQname) break;
        if (!delegation) {
            const childNsResponse = authoritativeResponses.find(response => response.hasApexNs);
            let dsConfirmsDelegation = false;

            if (!childNsResponse && !hasSoa) {
                for (const { serverIp } of authoritativeResponses) {
                    const dsResponse = await queryUDP(qname, serverIp, dnsResponseCache, 'DS');
                    if (logExplorationError(dsResponse, qname, 'DS', serverIp, currentParent, currentParentLogId)) continue;

                    const dsAnswers = dsResponse.answers || [];
                    if (dsAnswers.some(record => record.type === 'DS' && normalizeDnsName(record.name) === qname)) {
                        dsConfirmsDelegation = true;
                        break;
                    }
                }
            }

            if (childNsResponse || dsConfirmsDelegation || hasSoa) {
                apexCheckParentLogId = currentParentLogId || (currentParent
                    ? [...explorationLogs].reverse().find(log => log.server === currentParent)?.id || null
                    : null);
                parentNs = currentNs;
                parentServerIPs = currentServerIPs;
                lastColocatedDelegation = {
                    zoneApex: qname, dsConfirmsDelegation, order: qnameIndex,
                    serverIPs: [...currentServerIPs], serverNameMap: { ...currentServerNameMap }
                };
                const colocatedLog = pushExplorationLog(
                    'COLOCATED_DELEGATION',
                    `${qname} は親ゾーンと同じ権威サーバーに存在する子ゾーンです。親側の referral は取得できず、親が保持する委任 NS との比較は DNS 問い合わせだけでは実施できません。${dsConfirmsDelegation ? ' DS レコードでゾーンカットを確認しました。' : childNsResponse ? ' 子ゾーンの apex NS 応答を確認しました。' : ' 子ゾーンの権威 SOA 応答を確認しました。'}`,
                    currentNs,
                    currentParent
                );
                colocatedParentLogId = colocatedLog.id;
                qnameIndex++;
                continue;
            }

            if (authoritativeResponses.length > 0 && !lastColocatedDelegation) {
                const isLastQname = qnameIndex === minimizedQnames.length - 1;
                if (isLastQname) {
                    pushExplorationLog(
                        'NO_DELEGATION_FOR_QNAME',
                        `${qname} はゾーン頂点ではないため、委任 NS は見つかりませんでした。上位ゾーンを特定できた場合は、その委任状態を確認します。`,
                        currentNs,
                        currentParent,
                        { parentLogId: currentParentLogId }
                    );
                    hasNoDelegationForQname = true;
                    break;
                }
            }

            qnameIndex++;
            continue;
        }

        const prepareReferral = referralResponse => {
            const referral = getReferralNameserverCandidates(
                referralResponse.nsRecords, referralResponse.additionals, referralResponse.nextZone,
                { gluePolicy: REFERRAL_GLUE_POLICY, serverZone: currentZone }
            );
            const nextNsNames = referral.candidates.map(candidate => candidate.nsName);
            return { referral, nextNsNames, key: getReferralKey(nextNsNames, referral.addressRecords) };
        };
        // 委任先の問い合わせ先を、in-domain glue と NS 名の名前解決から求める。
        const followReferral = async ({ referral, nextNsNames }) => {
            const inBailiwickGlueRecords = referral.addressRecords;
            const inBailiwickGlueNames = new Set(inBailiwickGlueRecords.map(record => normalizeDnsName(record.name)));
            const glueIPs = inBailiwickGlueRecords.map(record => record.data);
            const nextServerNameMap = {};
            glueIPs.forEach(serverIp => {
                const glueRecord = inBailiwickGlueRecords.find(record => record.data === serverIp);
                if (glueRecord && !nextServerNameMap[serverIp]) nextServerNameMap[serverIp] = normalizeDnsName(glueRecord.name);
            });
            // in-bailiwick glue が無い NS 名は、他の NS 名が glue を持っていても個別に名前解決を試みる。
            const nsNamesNeedingResolution = nextNsNames.filter(nsName => !inBailiwickGlueNames.has(nsName));
            const resolvedIPsByName = await Promise.all(nsNamesNeedingResolution.map(nsName =>
                resolveNsAddress(nsName, resolveIPs, resolverDependencies)));
            resolvedIPsByName.forEach(({ nsName, resolvedIps }) => {
                (resolvedIps || []).forEach(serverIp => {
                    if (!nextServerNameMap[serverIp]) nextServerNameMap[serverIp] = nsName;
                });
            });
            const candidateServerIPs = [...new Set([...glueIPs, ...resolvedIPsByName.flatMap(({ resolvedIps }) => resolvedIps || [])])];
            const { allowed, blocked, truncated } = selectServerIPs(candidateServerIPs, dependencies);
            return {
                nextNsNames, glueIPs, nextServerNameMap, resolvedIPsByName,
                nextServerIPs: allowed, blockedServerIPs: blocked, truncatedServerIPs: truncated,
                unresolvedNsNames: resolvedIPsByName.filter(({ resolvedIps }) => !resolvedIps?.length).map(({ nsName }) => nsName)
            };
        };

        // 試した委任の名前解決結果は、追跡先に採用したかにかかわらず、委任を返した親サーバーと対応付けて残す。
        const triedResolutions = [];
        const recordResolutions = (referralResponse, result) => triedResolutions.push(...result.resolvedIPsByName
            .map(resolution => ({ ...resolution, referralServer: referralResponse.serverIp })));
        const firstReferral = prepareReferral(delegation);
        let followed = await followReferral(firstReferral);
        recordResolutions(delegation, followed);
        if (followed.nextServerIPs.length === 0) {
            // 最初の委任では問い合わせ先を得られない場合は、内容の異なるほかの親サーバーの委任をたどる。
            const triedKeys = new Set([firstReferral.key]);
            for (const referralResponse of referralResponses) {
                const prepared = prepareReferral(referralResponse);
                if (triedKeys.has(prepared.key)) continue;
                triedKeys.add(prepared.key);
                const alternative = await followReferral(prepared);
                recordResolutions(referralResponse, alternative);
                if (alternative.nextServerIPs.length > 0) {
                    delegation = referralResponse;
                    followed = alternative;
                    break;
                }
            }
        }
        const {
            nextNsNames, glueIPs, nextServerNameMap,
            nextServerIPs, blockedServerIPs, truncatedServerIPs, unresolvedNsNames
        } = followed;

        parentGlueInfos = serverResponses.map(({ serverIp, res }) => {
            const serverName = currentServerNameMap[serverIp] || currentNs;
            if (res.error) {
                return {
                    server: serverIp, serverName, parentZone: currentZone || '.',
                    delegatedZone: qname, records: null, nsRrset: null,
                    error: res.error, detail: res.detail || ''
                };
            }
            if (res.rcode !== undefined && res.rcode !== 'NOERROR' && res.rcode !== 'NXDOMAIN') {
                return {
                    server: serverIp, serverName, parentZone: currentZone || '.',
                    delegatedZone: qname, records: null, nsRrset: null,
                    error: res.rcode,
                    detail: `親サーバーが予期しない DNS 応答を返しました (rcode: ${res.rcode})。`
                };
            }
            const nsRecords = (res.authorities || []).filter(record =>
                record.type === 'NS' && normalizeDnsName(record.name) === qname
            );
            return {
                ...buildGlueInfo(res.additionals || [], nsRecords, currentZone, serverIp, serverName),
                delegatedZone: qname,
                nsRrset: getDelegationNsRrset(nsRecords, qname)
            };
        });
        parentNsComparison = summarizeNsRrsets(parentGlueInfos);

        const delegationLog = pushExplorationLog('FOLLOW_DELEGATION', `${qname} に対して ${nextNsNames.join(', ')} を示しました。 (${delegation.serverIp})`, currentNs, currentParent, {
            parentLogId: currentParentLogId,
            nextServer: nextNsNames,
            glueIPs,
            glueInfo: buildGlueInfo(delegation.additionals, delegation.nsRecords, currentZone, delegation.serverIp, currentServerNameMap[delegation.serverIp] || currentNs),
            fallbackAddressNotes: [],
            ...buildAddressSelectionNotes(blockedServerIPs, truncatedServerIPs, nextServerNameMap),
            rfc9471: summarizeRfc9471Referral(delegation.nsRecords, delegation.additionals, '', currentZone),
            ...(triedResolutions.length > 0 ? { nsAddressResolutions: triedResolutions } : {}),
            nsResolutionWarning: unresolvedNsNames.length > 0 ? { names: unresolvedNsNames } : null
        });

        if (nextServerIPs.length === 0 && blockedServerIPs.length > 0) {
            pushExplorationLog(
                'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
                `委任先 NS レコード (${nextNsNames.join(', ')}) の IP アドレス [${blockedServerIPs.join(', ')}] はグローバルユニキャストアドレスではないため、ゾーン頂点を確認できません。`,
                currentNs,
                currentParent
            );
            hasZoneApexLookupFailure = true;
            break;
        }

        if (nextServerIPs.length === 0) {
            pushExplorationLog(
                'LAME_DELEGATION_NO_NS_IP_ADDRESS',
                `委任先 NS レコード (${nextNsNames.join(', ')}) の IP アドレスを取得できないため、ゾーン頂点を確認できません。`,
                currentNs,
                currentParent
            );
            hasZoneApexLookupFailure = true;
            break;
        }

        parentNs = currentNs;
        // 親サーバー間で委任の内容が異なる場合は、内容ごとに 1 台ずつ委任先を追跡する。
        parentServerIPs = selectReferralRepresentatives(parentGlueInfos, delegation.serverIp);
        parentServerNameMap = Object.fromEntries(parentServerIPs.map(serverIp =>
            [serverIp, currentServerNameMap[serverIp] || currentNs]));
        currentNs = nextNsNames.join(', ');
        currentServerIPs = nextServerIPs;
        currentServerNameMap = nextServerNameMap;
        parentZone = currentZone;
        currentZone = delegation.nextZone;
        lastDelegatedZone = delegation.nextZone;
        lastDelegatedOrder = qnameIndex;
        apexCheckParentLogId = delegationLog.id;
        qnameIndex++;

        // 最終入力名への委任がある場合は、委任先で CNAME/DNAME か確認する。
        if (qnameIndex >= minimizedQnames.length) {
            const childResponses = await queryExplorationNs(qname, currentNs, delegationLog.id, false);
            for (const {
                serverIp, hasApexNs, hasApexSoa, isAuthoritative, cnameRecord: childCnameRecord, dnameRecord: childDnameRecord
            } of childResponses.results) {
                if (hasCnameOrDname) continue;
                if (childCnameRecord && !childDnameRecord) {
                    logContinuingCname(childCnameRecord, serverIp, currentNs, delegationLog.id, hasApexNs, hasApexSoa, isAuthoritative);
                    continue;
                }
                const delegatedCnameRecord = childCnameRecord && normalizeDnsName(childCnameRecord.name) === qname;
                if (childCnameRecord || childDnameRecord) {
                    const detail = delegatedCnameRecord
                        ? `委任先で入力名の CNAME (${qname} -> ${normalizeDnsName(childCnameRecord.data)}) を検出しました。親にはこの名前への委任があります。正常なゾーン頂点では CNAME は SOA・NS と共存できません。ゾーン設定または委任先の応答を確認してください。CNAME の参照先は追跡せず、委任の検査を終了します。 (${serverIp})`
                        : childCnameRecord
                        ? `入力名は CNAME (${normalizeDnsName(childCnameRecord.name)} -> ${normalizeDnsName(childCnameRecord.data)}) です。CNAME の参照先は追跡せず、委任の検査を終了します。 (${serverIp})`
                        : `回答に DNAME が含まれており、ゾーン頂点を確定できませんでした。 (${serverIp})`;
                    pushExplorationLog(
                        delegatedCnameRecord ? 'DELEGATED_CNAME_FOUND' : childCnameRecord ? 'CNAME_FOUND' : 'DNAME_FOUND',
                        detail, currentNs, currentNs,
                        {
                            parentLogId: delegationLog.id,
                            ...(childCnameRecord ? {
                                cnameOwner: normalizeDnsName(childCnameRecord.name),
                                cnameTarget: normalizeDnsName(childCnameRecord.data)
                            } : {})
                        }
                    );
                    hasCnameOrDname = true;
                }
            }
        }
    }

    if (!hasCnameOrDname && !hasZoneApexLookupFailure && lastColocatedDelegation && lastColocatedDelegation.order > lastDelegatedOrder) {
        zoneApex = lastColocatedDelegation.zoneApex;
        parentDelegationUnavailable = true;
        pushExplorationLog('ZONE_CANDIDATE_FOUND', `検査対象の名前: ${zoneApex}。親ゾーンと同じ権威サーバーで提供されているため、親側の委任情報は使用できません。`, currentNs, parentNs || null, { parentLogId: colocatedParentLogId, qname: zoneApex });
    } else if (!hasCnameOrDname && !hasZoneApexLookupFailure && lastDelegatedZone) {
        zoneApex = lastDelegatedZone;
        pushExplorationLog('ZONE_CANDIDATE_FOUND', `検査対象の名前: ${zoneApex}。親ゾーンの委任情報を使用して検査します。`, currentNs, parentNs || null, { qname: zoneApex });
    }

    return {
        currentNs: currentNs,
        parentNs: parentNs,
        parentServerIPs: parentServerIPs,
        parentServerNameMap: parentServerNameMap,
        parentZone: parentZone,
        parentGlueInfos: parentDelegationUnavailable || (!zoneApex && !hasZoneApexLookupFailure)
            ? [] : parentGlueInfos,
        parentNsComparison: parentDelegationUnavailable || (!zoneApex && !hasZoneApexLookupFailure)
            ? null : parentNsComparison,
        zoneApex: zoneApex,
        hasCnameOrDname,
        hasAddressRecordWithoutDelegation,
        hasNoDelegationForQname,
        hasZoneApexLookupFailure,
        parentDelegationUnavailable: parentDelegationUnavailable,
        apexCheckParentLogId,
        colocatedDelegation: lastColocatedDelegation,
        explorationLogs: explorationLogs,
        errorLogs: explorationLogs
    };
}

function formatQueryTimeoutDetail(type, response) {
    const prefix = response.transport === 'tcp' && response.retryFrom === 'udp-truncated'
        ? 'UDP 応答が切り詰められ、TCP に切り替えた '
        : response.transport === 'tcp' ? 'TCP での '
        : response.transport === 'udp' ? 'UDP での ' : '';
    const attempts = response.udpAttempts > 1 ? ` (UDP 送信: ${response.udpAttempts} 回)` : '';
    const cached = response.isCached ? ' (キャッシュした結果を再利用)' : '';
    return `${prefix}${type} 問い合わせがタイムアウトしました。${attempts}${cached}`;
}

async function checkColocatedServers(zone, serverIPs, serverNameMap, dnsResponseCache, dependencies) {
    const queryUDP = createQueryFunction(dependencies);
    const isAuthoritative = response =>
        !response.error && (response.rcode === undefined || response.rcode === 'NOERROR') &&
        (response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0;
    const responseDescription = response => {
        if (response.error) return `${response.error}${response.detail ? ` (${response.detail})` : ''}`;
        const answer = (response.answers || []).map(record => `${record.type} ${record.name}`).join(', ');
        const authority = (response.authorities || []).filter(record => record.type === 'SOA' || record.type === 'NS')
            .map(record => `${record.type} ${record.name}`).join(', ');
        return `${response.rcode || 'NOERROR'} (AA=${(response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0 ? 1 : 0}${answer ? `; Answer: ${answer}` : ''}${authority ? `; Authority: ${authority}` : ''})`;
    };
    const usableNegativeResponse = response => !(response.authorities || []).some(record =>
        record.type === 'NS' || (record.type === 'SOA' && normalizeDnsName(record.name) !== zone)
    );

    return Promise.all(serverIPs.map(async server => {
        const [nsResponse, soaResponse] = await Promise.all([
            queryUDP(zone, server, dnsResponseCache, 'NS'),
            queryUDP(zone, server, dnsResponseCache, 'SOA')
        ]);
        const nsAnswers = nsResponse.answers || [];
        const soaAnswers = soaResponse.answers || [];
        const nsRecords = isAuthoritative(nsResponse) ? [...new Set(nsAnswers
            .filter(record => record.type === 'NS' && normalizeDnsName(record.name) === zone)
            .map(record => normalizeDnsName(record.data)))].sort() : [];
        const soaRecord = isAuthoritative(soaResponse) && soaAnswers.find(record =>
            record.type === 'SOA' && normalizeDnsName(record.name) === zone
        );
        const missingNs = !!soaRecord && isAuthoritative(nsResponse) &&
            nsAnswers.length === 0 && usableNegativeResponse(nsResponse);
        const missingSoa = nsRecords.length > 0 && isAuthoritative(soaResponse) &&
            soaAnswers.length === 0 && usableNegativeResponse(soaResponse);
        const nsRrset = nsRecords.length > 0 ? nsRecords : missingNs ? [] : null;
        const soaMatch = soaRecord
            ? { success: true, zone, owner: zone, ownerMatch: true, record: getSoaRecordData(soaRecord) }
            : {
                success: false, zone, record: null,
                ...(missingSoa ? { authoritative: true, soaPresent: false } : {}),
                failure: missingSoa
                    ? { status: 'LAME_DELEGATION_NO_AUTHORITY_SOA', detail: '対象ゾーンの権威 SOA 応答がありません。' }
                    : { status: 'COLOCATED_ZONE_INCOMPLETE', detail: `SOA: ${responseDescription(soaResponse)}` }
            };
        const incomplete = nsRrset === null || (!soaRecord && !missingSoa);
        return {
            server, serverName: serverNameMap[server] || '', parent: null,
            status: incomplete ? 'COLOCATED_ZONE_INCOMPLETE' : 'COLOCATED_ZONE_CHECK',
            detail: `親子同居の到達済みサーバーで子ゾーンの検査${incomplete ? 'は不完全です。' : 'を行いました。'} NS: ${responseDescription(nsResponse)}; SOA: ${responseDescription(soaResponse)}`,
            nsMatch: null, glueMatches: null, childNsRrset: nsRrset, soaMatch,
            apexCname: findAuthoritativeCname(nsResponse, zone) || findAuthoritativeCname(soaResponse, zone),
            ...(nsResponse.retryWithoutEdns || soaResponse.retryWithoutEdns ? { ednsFallback: true } : {})
        };
    }));
}

async function traceDomain(zoneName, servers, dnsResponseCache, parentIP = null, currentDepth = 1, expectedNSList = [], parentGlueMap = {}, dependencies = {}, serverNameMap = {}, currentZone = '', visitedServerIPs = []) {
    const resolveIPs = dependencies.resolveServerIPs || resolveServerIPs;
    const queryUDP = createQueryFunction(dependencies);
    const recordCheckUnavailableServers = dependencies.recordCheckUnavailableServers;
    const recordUnavailableRecordCheckServer = (server, serverName, reason, detail) => {
        if (!recordCheckUnavailableServers) return;
        recordCheckUnavailableServers.set(`${server}|${reason}`, {
            server,
            serverName: serverName || '',
            reason,
            detail
        });
    };
    // TCP での応答確認は、TCP の問い合わせ関数を差し替えた場合か、実通信の場合だけ行う
    // (UDP だけを差し替えたテストなどで、実ネットワークへ送らないようにする)。
    const queryTCP = dependencies.queryDirectlyTCP || usesDefaultTransport(dependencies)
        ? createQueryFunction(dependencies, 'tcp') : null;
    // 検査内で取得した NS・A/AAAA 応答は保持して再利用する。照合だけの項目も、最初に表示した応答と同じ応答で照合する
    // (TTL 切れによる再送や、その間の応答の変化・タイムアウトで結果が食い違わないようにする)。
    const traceResponses = dependencies.traceResponses;
    const queryInTrace = traceResponses ? (name, serverIp, cache, type) => {
        const key = `${serverIp}|${normalizeDnsName(name)}|${type}`;
        if (!traceResponses.has(key)) traceResponses.set(key, queryUDP(name, serverIp, cache, type));
        return traceResponses.get(key);
    } : queryUDP;
    const resolverDependencies = createResolverDependencies(dependencies, dnsResponseCache, queryUDP);
    let results = [];
    if (currentDepth > 10) {
        results.push({
            server: servers[0] || '',
            serverName: serverNameMap[servers[0]] || '',
            parent: parentIP,
            status: 'LAME_DELEGATION_MAX_DEPTH',
            detail: `委任チェーンが上限 (${10}) に達したため、以降の追跡を打ち切りました。`,
            nsMatch: null,
            glueMatches: null
        });
        return results;
    }

    const queriedServerLogs = [];
    const tcpChecks = [];
    // 照合だけの項目は、ほかの親サーバーの下で問い合わせ済みの委任先について、この親の委任 (NS 名と Glue) と照合する。
    // サーバー自体の応答 (SOA、子サーバー間の比較、lame・EDNS の判定、その先の追跡) は、問い合わせ済みの項目で示す。
    const comparisonOnly = dependencies.comparisonOnly === true;
    const isChildServer = currentDepth === 2 && !comparisonOnly;
    const serverResults = await Promise.all(servers.map(async (serverIp) => {
        let results = [];
        let logEntry = {
            server: serverIp,
            serverName: serverNameMap[serverIp] || '',
            parent: parentIP,
            status: 'Querying',
            detail: '',
            nsMatch: null,
            glueMatches: null,
            soaMatch: null,
            ...(isChildServer ? { childNsRrset: null } : {})
        };
        queriedServerLogs.push(logEntry);
        const visitedOnPath = new Set([...visitedServerIPs, serverIp]);
        // 委任先が TCP でも応答するかを、UDP の問い合わせと並行して確認する (RFC 7766、RFC 9210)。
        // UDP で応答がない場合も確認し、どの経路で終わっても結果を記録する (traceDomain の最後で待つ)。
        // 応答キャッシュのキーは UDP と TCP を区別しないため、UDP の応答を再利用しないよう専用のキャッシュを使う。
        // 宛先制限・送信数の上限・中断では TCP の到達性を判定できないため、結果を記録しない。
        if (isChildServer && queryTCP) {
            tcpChecks.push(queryTCP(normalizeDnsName(currentZone || zoneName), serverIp, new Map(), 'SOA').then(response => {
                if (['BLOCKED_ADDRESS', 'QUERY_LIMIT_EXCEEDED', 'ABORTED'].includes(response.error)) return;
                logEntry.tcpCheck = response.error ? { success: false, error: response.error } : { success: true };
            }));
        }

        const res = await queryInTrace(zoneName, serverIp, dnsResponseCache, 'NS');
        if (isChildServer) logEntry.apexCname = findAuthoritativeCname(res, normalizeDnsName(zoneName));
        // EDNS 付きの問い合わせに FORMERR を返し、EDNS なしで再試行したサーバーは EDNS 非対応として示す。
        if (res.retryWithoutEdns && !comparisonOnly) logEntry.ednsFallback = true;

        if (res.error === 'TIMEOUT') {
            logEntry.status = 'LAME_DELEGATION_TIMEOUT';
            logEntry.detail = formatQueryTimeoutDetail('NS', res);
            results.push(logEntry);
            return results;
        }

        if (res.error === 'BLOCKED_ADDRESS') {
            logEntry.status = 'LAME_DELEGATION_NON_PUBLIC_ADDRESS';
            logEntry.detail = res.detail;
            results.push(logEntry);
            return results;
        }

        if (res.error === 'QUERY_LIMIT_EXCEEDED') {
            logEntry.status = 'QUERY_LIMIT_EXCEEDED';
            logEntry.detail = res.detail;
            results.push(logEntry);
            return results;
        }

        if (res.error) {
            logEntry.status = 'NETWORK_ERROR';
            logEntry.detail = `エラー: ${res.error}${res.detail ? ' - ' + res.detail : ''}`;
            results.push(logEntry);
            return results;
        }

        if (res.rcode !== undefined && res.rcode !== 'NOERROR') {
            logEntry.status = 'UNEXPECTED_RESPONSE';
            logEntry.detail = `予期しない DNS 応答です (${serverIp}, qname: ${zoneName}, qtype: NS, rcode: ${res.rcode}, AA: ${(res.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0})。`;
            // lame delegation は記録するが、第三者がゾーンを作成できるかは DNS 事業者ごとの仕様を確認していない。
            if (isChildServer && res.rcode === 'REFUSED') logEntry.lameDelegation = 'REFUSED';
            results.push(logEntry);
            return results;
        }

        let soaFailureStatus = null;
        let soaFailureDetail = '';
        if (currentDepth > 1 && !comparisonOnly) {
            const soaName = normalizeDnsName(currentZone || zoneName);
            const soaRes = await queryUDP(soaName, serverIp, dnsResponseCache, 'SOA');
            if (isChildServer) logEntry.apexCname ||= findAuthoritativeCname(soaRes, soaName);
            if (soaRes.retryWithoutEdns) logEntry.ednsFallback = true;
            const soaCacheNote = soaRes.isCached ? ' (キャッシュ再利用)' : '';
            if (soaRes.error) {
                if (soaRes.error === 'TIMEOUT') {
                    soaFailureStatus = 'LAME_DELEGATION_TIMEOUT';
                    soaFailureDetail = formatQueryTimeoutDetail('SOA', soaRes);
                } else if (soaRes.error === 'BLOCKED_ADDRESS') {
                    soaFailureStatus = 'LAME_DELEGATION_NON_PUBLIC_ADDRESS';
                    soaFailureDetail = soaRes.detail;
                } else if (soaRes.error === 'QUERY_LIMIT_EXCEEDED') {
                    soaFailureStatus = 'QUERY_LIMIT_EXCEEDED';
                    soaFailureDetail = soaRes.detail;
                } else {
                    soaFailureStatus = 'NETWORK_ERROR';
                    soaFailureDetail = `SOA 問い合わせエラー: ${soaRes.error}${soaRes.detail ? ` - ${soaRes.detail}` : ''}`;
                }
                logEntry.soaMatch = { success: false, zone: soaName, record: null };
            } else if (soaRes.rcode !== undefined && soaRes.rcode !== 'NOERROR') {
                soaFailureStatus = 'UNEXPECTED_RESPONSE';
                soaFailureDetail = `SOA 問い合わせが予期しない応答を返しました (${serverIp}, qname: ${soaName}, qtype: SOA, rcode: ${soaRes.rcode}, AA: ${(soaRes.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0})。`;
                logEntry.soaMatch = { success: false, zone: soaName, record: null };
            } else {
                const soaIsAuthoritative = (soaRes.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0;
                const soaRecords = (soaRes.answers || []).filter(record => record.type === 'SOA');
                const soaRecord = soaRecords.find(record => normalizeDnsName(record.name) === soaName) || soaRecords[0];
                const soaOwner = soaRecord ? normalizeDnsName(soaRecord.name) : null;
                if (soaIsAuthoritative && soaRecord && soaOwner !== soaName) {
                    soaFailureStatus = 'LAME_DELEGATION_SOA_OWNER_MISMATCH';
                    soaFailureDetail = `SOA Owner ${soaOwner || '(不明)'} が対象ゾーン ${soaName} と一致しません。${soaCacheNote}`;
                    logEntry.soaMatch = {
                        success: false,
                        zone: soaName,
                        record: getSoaRecordData(soaRecord),
                        owner: soaOwner,
                        ownerMatch: false,
                        authoritative: true,
                        soaPresent: true
                    };
                } else if (soaIsAuthoritative && soaRecord) {
                    logEntry.soaMatch = {
                        success: true,
                        zone: soaName,
                        owner: soaOwner,
                        ownerMatch: true,
                        record: getSoaRecordData(soaRecord)
                    };
                } else {
                    soaFailureStatus = 'LAME_DELEGATION_NO_AUTHORITY_SOA';
                    soaFailureDetail = `対象ゾーン ${soaName} の SOA が AA=1 で返りませんでした (AA: ${soaIsAuthoritative}, SOA: ${soaRecord ? 'あり' : 'なし'})。${soaCacheNote}`;
                    const otherAuthoritySoaOwners = soaIsAuthoritative && !soaRecord
                        ? [...new Set((soaRes.authorities || [])
                            .filter(record => record.type === 'SOA' && typeof record.name === 'string' && record.name.trim())
                            .map(record => normalizeDnsName(record.name) || '.')
                            .filter(owner => owner !== soaName))]
                        : [];
                    logEntry.soaMatch = {
                        success: false, zone: soaName, record: null,
                        owner: soaOwner,
                        ownerMatch: soaRecord ? soaOwner === soaName : null,
                        authoritative: soaIsAuthoritative, soaPresent: !!soaRecord,
                        ...(otherAuthoritySoaOwners.length ? { otherAuthoritySoaOwners } : {}),
                        ...(findAuthoritativeCname(soaRes, soaName) ? { cname: true } : {})
                    };
                }
            }
            if (logEntry.soaMatch) {
                logEntry.soaMatch.cached = !!soaRes.isCached;
                if (soaFailureStatus) logEntry.soaMatch.failure = { status: soaFailureStatus, detail: soaFailureDetail };
            }
        }

        const pushLogEntry = () => {
            if (soaFailureStatus && ['SUCCESS', 'DELEGATED', 'LAME_DELEGATION_NO_AUTHORITY_NS', 'GLUE_COMPARISON_INCOMPLETE'].includes(logEntry.status)) {
                logEntry.status = soaFailureStatus;
                logEntry.detail = `${logEntry.detail} ${soaFailureDetail}`;
            }
            results.push(logEntry);
            return results;
        };

        const AUTHORITATIVE_ANSWER = dnsPacket.AUTHORITATIVE_ANSWER || 1024;
        const isAuthoritative = (res.flags & AUTHORITATIVE_ANSWER) !== 0;
        if (isChildServer && !isAuthoritative) logEntry.lameDelegation = 'NOT_AUTHORITATIVE';
        const answers = res.answers || [];
        const authorities = res.authorities || [];
        const additionals = res.additionals || [];
        const parentHasCname = currentDepth === 1 && answers.some(record => record.type === 'CNAME');
        const nsRecords = authorities.filter(r => r.type === 'NS' && isValidReferral(
            r.name, currentZone, zoneName, { queryNamePolicy: parentHasCname ? 'exact' : 'related', requireBelowServerZone: false }
        ));
        if (currentDepth === 1) {
            logEntry.glueInfo = buildGlueInfo(additionals, nsRecords, currentZone, serverIp, logEntry.serverName);
        }

        const cacheNote = res.isCached ? ' (キャッシュ再利用)' : '';

        if (isChildServer && logEntry.apexCname && !answers.some(record =>
            record.type === 'NS' && normalizeDnsName(record.name) === normalizeDnsName(zoneName)
        )) {
            logEntry.status = 'LAME_DELEGATION_CNAME';
            logEntry.detail = `委任先が検査対象 ${zoneName} の CNAME (${normalizeDnsName(logEntry.apexCname.name)} -> ${normalizeDnsName(logEntry.apexCname.data)}) を権威応答しました。正常なゾーン頂点として確認できません。`;
            return pushLogEntry();
        }

        if (isAuthoritative && answers.length === 0) {
            if (isChildServer && logEntry.soaMatch?.record && logEntry.soaMatch.ownerMatch === true) {
                logEntry.childNsRrset = [];
            }
            logEntry.status = 'LAME_DELEGATION_NO_APEX_NS';
            logEntry.detail = `対象ゾーンの NS 問い合わせには権威応答 (AA=1) がありましたが、Answer セクションは空でした。${cacheNote}`;
            return pushLogEntry();
        }

        if (isAuthoritative && answers.length > 0 && !(parentHasCname && nsRecords.length > 0)) {
            logEntry.status = 'SUCCESS';
            const apex = normalizeDnsName(zoneName);
            const childNsRrset = [...new Set(answers
                .filter(record => record.type === 'NS' && normalizeDnsName(record.name) === apex)
                .map(record => normalizeDnsName(record.data)))].sort();
            if (isChildServer && childNsRrset.length === 0) {
                logEntry.status = 'LAME_DELEGATION_NO_AUTHORITY_NS';
                logEntry.detail = `対象名 ${zoneName} の権威 NS 応答を確認できませんでした。${cacheNote}`;
                return pushLogEntry();
            }
            if (isChildServer) logEntry.childNsRrset = childNsRrset;

            const parentNsRrset = [...new Set(expectedNSList.map(ns => normalizeDnsName(ns)))].sort();
            if (parentNsRrset.length > 0) {
                const isMatch = childNsRrset.length === parentNsRrset.length &&
                    childNsRrset.every((ns, index) => ns === parentNsRrset[index]);
                logEntry.nsMatch = {
                    success: isMatch,
                    parentNs: parentNsRrset,
                    childNs: childNsRrset,
                    cached: !!res.isCached
                };
                if (!isMatch) logEntry.status = 'LAME_DELEGATION_NOT_MATCH';
            }

            // 同じアドレスを複数の NS 名が Glue に持つ場合は、NS 名ごとに照合する。
            const glueNsNames = Object.keys(parentGlueMap).filter(name => parentGlueMap[name].includes(serverIp));

            if (glueNsNames.length > 0) {
                logEntry.glueMatches = await Promise.all(glueNsNames.map(nsName => compareAuthoritativeGlue(
                    nsName, serverIp, parentGlueMap[nsName], dnsResponseCache, queryInTrace
                )));
                const glueStatuses = logEntry.glueMatches.map(({ status }) => status);
                if (glueStatuses.includes('MISMATCH') || glueStatuses.includes('MISMATCH_INCOMPLETE')) {
                    logEntry.status = 'LAME_DELEGATION_NOT_MATCH';
                } else if (glueStatuses.includes('INCOMPLETE') && logEntry.status === 'SUCCESS') {
                    logEntry.status = 'GLUE_COMPARISON_INCOMPLETE';
                }
            }

            if (logEntry.status === 'GLUE_COMPARISON_INCOMPLETE') {
                logEntry.detail = `委任先から権威 A/AAAA 応答を一部または全部取得できず、Glue の照合は不完全です。${cacheNote}`;
            } else if (logEntry.status !== 'SUCCESS') {
                logEntry.detail = `委任元 (親) と委任先 (子) とで情報が一致していません。${cacheNote}`;
            } else {
                logEntry.detail = `正しく委任できています。${cacheNote}`;
            }
            return pushLogEntry();
        }

        if (nsRecords.length > 0) {
            logEntry.status = 'DELEGATED';
            logEntry.detail = `応答の AUTHORITY SECTION に、委任先を示す NS レコードが ${nsRecords.length} 件あります。${cacheNote}`;
            pushLogEntry();
            if (comparisonOnly) return results;

            const delegatedZone = normalizeDnsName(nsRecords[0].name);
            const referral = getReferralNameserverCandidates(nsRecords, additionals, delegatedZone, {
                gluePolicy: REFERRAL_GLUE_POLICY, serverZone: currentZone
            });
            const currentNSNames = referral.candidates.map(candidate => candidate.nsName);
            logEntry.rfc9471 = summarizeRfc9471Referral(nsRecords, additionals, res.retryFrom, currentZone);

            let nextGlueMap = {};
            let nextServerIPs = [];
            let nextServerNameMap = {};
            const nsAddressResolutions = [];

            for (const { nsName: nsKey, addressRecords: matchedGlues } of referral.candidates) {
                nextGlueMap[nsKey] = [];
                matchedGlues.forEach(g => {
                    nextGlueMap[nsKey].push(g.data);
                    nextServerIPs.push(g.data);
                    if (!nextServerNameMap[g.data]) nextServerNameMap[g.data] = nsKey;
                });

                if (matchedGlues.length === 0) {
                    const resolution = await resolveNsAddress(nsKey, resolveIPs, resolverDependencies);
                    nsAddressResolutions.push(resolution);
                    (resolution.resolvedIps || []).forEach(ip => {
                        nextServerIPs.push(ip);
                        if (!nextServerNameMap[ip]) nextServerNameMap[ip] = nsKey;
                    });
                }
            }
            logEntry.delegatedZone = delegatedZone;
            const adoptedGlueNsNames = Object.keys(nextGlueMap).filter(name => nextGlueMap[name].length > 0);
            if (adoptedGlueNsNames.length > 0) logEntry.adoptedGlueNsNames = adoptedGlueNsNames;
            if (nsAddressResolutions.length > 0) logEntry.nsAddressResolutions = nsAddressResolutions;

            logEntry.fallbackAddressNotes = [];
            const { allowed: allowedServerIPs, blocked: blockedServerIPs, truncated: truncatedServerIPs } = selectServerIPs(nextServerIPs, dependencies);
            if (currentDepth === 1 && delegatedZone === normalizeDnsName(zoneName)) {
                for (const ip of blockedServerIPs) {
                    recordUnavailableRecordCheckServer(ip, nextServerNameMap[ip], 'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
                        `委任先 NS の IP アドレス (${ip}) はグローバルユニキャストアドレスではないため、問い合わせを行いません。`);
                }
                for (const ip of truncatedServerIPs) {
                    recordUnavailableRecordCheckServer(ip, nextServerNameMap[ip], 'ADDRESS_LIMIT_EXCEEDED',
                        `NS の IP アドレスが上限 (${MAX_NS_ADDRESSES_PER_REFERRAL}) を超えたため、${ip} には問い合わせていません。`);
                }
                for (const resolution of nsAddressResolutions) {
                    if (resolution.resolvedIps?.length) continue;
                    const reason = resolution.status === 'SKIPPED'
                        ? 'QUERY_LIMIT_EXCEEDED'
                        : 'LAME_DELEGATION_NO_NS_IP_ADDRESS';
                    recordUnavailableRecordCheckServer(resolution.nsName, resolution.nsName, reason,
                        `委任先 NS (${resolution.nsName}) の IP アドレスを取得できないため、問い合わせできません。`);
                }
            }
            Object.assign(logEntry, buildAddressSelectionNotes([], truncatedServerIPs, nextServerNameMap));
            for (const blockedServerIp of blockedServerIPs) {
                results.push({
                    server: blockedServerIp,
                    serverName: nextServerNameMap[blockedServerIp] || '',
                    parent: serverIp,
                    status: 'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
                    detail: `委任先 NS の IP アドレス (${blockedServerIp}) はグローバルユニキャストアドレスではないため、問い合わせを行いません。`,
                    nsMatch: null,
                    glueMatches: null
                });
            }
            nextServerIPs = allowedServerIPs;

            if (nextServerIPs.length > 0) {
                const visitedDestinations = nextServerIPs.filter(nextServerIp => visitedOnPath.has(nextServerIp));
                for (const visitedDestination of visitedDestinations) {
                    if (visitedDestination === serverIp) {
                        results.push({
                            server: serverIp,
                            serverName: serverNameMap[serverIp] || '',
                            parent: parentIP,
                            status: 'LAME_DELEGATION_NO_ZONE',
                            detail: `委任先 NS の一部 (${currentNSNames.join(', ')}) が、応答したサーバー自身 (${serverIp}) を指しています。このサーバーは対象ゾーンへの委任応答を返していますが、対象ゾーンについて権威応答していません。`
                        });
                    } else {
                        results.push({
                            server: visitedDestination,
                            serverName: nextServerNameMap[visitedDestination] || '',
                            parent: serverIp,
                            status: 'LAME_DELEGATION_NO_ZONE',
                            detail: `委任先 NS (${currentNSNames.join(', ')}) が、追跡済みのサーバー (${visitedDestination}) を指しています。このサーバーは対象ゾーンへの委任応答を返していますが、対象ゾーンについて権威応答していません。`
                        });
                    }
                }

                const childServerIPs = nextServerIPs.filter(nextServerIp => !visitedOnPath.has(nextServerIp));
                // ほかの親サーバーの下で問い合わせ済みの委任先は、もう一度は追跡せず、この親の委任との照合だけを行う。
                const tracedServers = currentDepth === 1 ? dependencies.tracedServers : null;
                const alreadyTracedIPs = tracedServers ? childServerIPs.filter(ip => tracedServers.has(ip)) : [];
                const untracedServerIPs = childServerIPs.filter(ip => !alreadyTracedIPs.includes(ip));
                if (visitedDestinations.length === 0 && untracedServerIPs.length > 0) {
                    untracedServerIPs.forEach(ip => tracedServers?.set(ip, { server: serverIp, serverName: logEntry.serverName }));
                    const childResults = await traceDomain(zoneName, untracedServerIPs, dnsResponseCache, serverIp, currentDepth + 1, currentNSNames, nextGlueMap, dependencies, nextServerNameMap, delegatedZone, [...visitedServerIPs, serverIp]);
                    results = results.concat(childResults);
                }
                if (visitedDestinations.length === 0 && alreadyTracedIPs.length > 0) {
                    const comparisons = await traceDomain(zoneName, alreadyTracedIPs, dnsResponseCache, serverIp, currentDepth + 1, currentNSNames, nextGlueMap,
                        { ...dependencies, comparisonOnly: true }, nextServerNameMap, delegatedZone, [...visitedServerIPs, serverIp]);
                    comparisons.forEach(log => { log.alreadyTracedUnder = tracedServers.get(log.server); });
                    results = results.concat(comparisons);
                }
            } else if (blockedServerIPs.length === 0) {
                results.push({
                    server: currentNSNames.join(', '), parent: serverIp, status: 'LAME_DELEGATION_NO_NS_IP_ADDRESS',
                    detail: `委任先 NS レコード (${currentNSNames.join(', ')}) の IP アドレスを取得できないため、追跡を継続できません。`
                });
            }
        } else {
            logEntry.status = 'LAME_DELEGATION_NO_AUTHORITY_NS';
            logEntry.detail = `応答の AUTHORITY SECTION に委任先の NS レコードがありません。委任情報が欠落している可能性があります。${cacheNote}`;
            pushLogEntry();
        }
        return results;
    }));
    await Promise.all(tcpChecks);
    summarizeSoaResponses(queriedServerLogs);
    return serverResults.flat();
}

async function queryDomainRecords(domainName, zoneApex, traceLog, dnsResponseCache, dependencies) {
    const queryUDP = createQueryFunction(dependencies);
    const queryTypes = ['A', 'AAAA', 'NS', 'SOA', 'CNAME'];
    const skippedStatuses = new Set([
        'ADDRESS_LIMIT_EXCEEDED',
        'LAME_DELEGATION_NO_NS_IP_ADDRESS',
        'LAME_DELEGATION_NON_PUBLIC_ADDRESS',
        'QUERY_LIMIT_EXCEEDED'
    ]);
    const childServerLogs = getChildServerLogs(traceLog);
    const servers = childServerLogs
        .filter(log => !skippedStatuses.has(log.status))
        .map(log => ({ server: log.server, serverName: log.serverName || '' }));
    const queriedServers = new Set(servers.map(server => server.server));
    const unavailableServerCandidates = childServerLogs
        .filter(log => skippedStatuses.has(log.status))
        .map(log => ({ server: log.server, serverName: log.serverName || '', reason: log.status }));
    for (const server of dependencies.recordCheckUnavailableServers?.values() || []) {
        if (!queriedServers.has(server.server)) unavailableServerCandidates.push(server);
    }
    const unavailableServers = [...new Map(unavailableServerCandidates.map(server =>
        [`${server.server}|${server.reason}`, server]
    )).values()];
    const serverResults = await Promise.all(servers.map(async server => {
        const records = await Promise.all(queryTypes.map(async type => {
            const response = await queryUDP(domainName, server.server, dnsResponseCache, type);
            const aa = !response.error && (response.flags & (dnsPacket.AUTHORITATIVE_ANSWER || 1024)) !== 0;
            const rcode = response.error ? null : response.rcode || 'NOERROR';
            const answers = (response.answers || [])
                .filter(record => queryTypes.includes(record.type))
                .map(record => ({
                    type: record.type,
                    name: normalizeDnsName(record.name),
                    data: record.data,
                    ...(Number.isFinite(record.ttl) ? { ttl: record.ttl } : {})
                }));
            const status = response.error || (rcode !== 'NOERROR' ? rcode
                : !aa ? 'NON_AUTHORITATIVE'
                    : answers.length > 0 ? 'ANSWER' : 'NO_DATA');
            return {
                type,
                status,
                rcode,
                authoritative: aa,
                answers,
                ...(response.error ? { error: response.error, detail: response.detail || '' } : {})
            };
        }));
        return { ...server, records };
    }));
    return {
        name: domainName,
        zoneApex,
        queryTypes,
        queriedServerCount: serverResults.length,
        servers: serverResults,
        unavailableServers,
        incomplete: serverResults.length === 0 || unavailableServers.length > 0 ||
            serverResults.some(server => server.records.some(record =>
                !record.authoritative || !['ANSWER', 'NO_DATA', 'NXDOMAIN'].includes(record.status)
            ))
    };
}

async function handleTrace(req, res, dnsDependencies, includeRecords = false) {
    // `domain` is the established API field; its normalized value is a domain name.
    const domainName = typeof req.body?.domain === 'string' ? normalizeUserDomain(req.body.domain) : '';
    if (!domainName) {
        return res.status(400).json({ error: 'ドメイン名を入力してください' });
    }

    const releaseTraceSlot = acquireTraceSlot(req, res);
    if (!releaseTraceSlot) return;

    const dnsResponseCache = new Map();
    const abortController = new AbortController();
    const abortOnResponseClose = () => {
        if (!res.writableEnded) abortController.abort();
    };
    res.once('close', abortOnResponseClose);
    let zoneApexTimer;
    const traceDependencies = {
        ...dnsDependencies,
        signal: abortController.signal,
        isAllowedServerIP: isPublicServerIP,
        queryBudget: createQueryBudget(MAX_QUERIES_PER_TRACE),
        ...(includeRecords ? { recordCheckUnavailableServers: new Map() } : {})
    };

    try {
        const zoneApexInfo = await Promise.race([
            getZoneApex(domainName, dnsResponseCache, traceDependencies),
            new Promise(resolve => {
                zoneApexTimer = setTimeout(() => {
                    abortController.abort();
                    resolve({
                        timedOut: true,
                        explorationLogs: [{
                            id: 'zone-apex-timeout',
                            server: '',
                            parent: null,
                            status: 'ZONE_APEX_LOOKUP_TIMEOUT',
                            detail: 'ゾーン頂点の探索が 30 秒以内に完了しませんでした。DNS サーバーの応答状況を確認してください。',
                            qname: null,
                            nsMatch: null,
                            glueMatches: null
                        }]
                    });
                }, 30000);
            })
        ]);
        clearTimeout(zoneApexTimer);
        if (res.destroyed) return;
        const explorationLog = zoneApexInfo.explorationLogs || zoneApexInfo.errorLogs || [];

        let traceLog = [];
        if (!zoneApexInfo.timedOut && zoneApexInfo.zoneApex !== '' && !zoneApexInfo.parentDelegationUnavailable) {
            const serverList = zoneApexInfo.parentServerIPs.length > 0
                ? zoneApexInfo.parentServerIPs
                : await dnsDependencies.resolveServerIPs('a.root-servers.net', createResolverDependencies(traceDependencies, dnsResponseCache, createQueryFunction(traceDependencies))) || [];
            const serverNameMap = zoneApexInfo.parentServerNameMap || Object.fromEntries(serverList.map(serverIp => [serverIp, zoneApexInfo.parentNs || 'a.root-servers.net']));
            // 委任の内容が異なる親サーバーを順に追跡する。共通の委任先は最初に返した親サーバーの下で問い合わせ、
            // ほかの親サーバーの下では、その親の委任との照合だけを示す。
            const parentTraceDependencies = { ...traceDependencies, tracedServers: new Map(), traceResponses: new Map() };
            for (const serverIp of serverList) {
                traceLog.push(...await traceDomain(zoneApexInfo.zoneApex, [serverIp], dnsResponseCache, null, 1, [], {},
                    parentTraceDependencies, serverNameMap, zoneApexInfo.parentZone || ''));
            }
        } else if (!zoneApexInfo.timedOut && zoneApexInfo.zoneApex !== '' && zoneApexInfo.parentDelegationUnavailable) {
            const dsConfirmation = zoneApexInfo.colocatedDelegation?.dsConfirmsDelegation
                ? ' DS レコードによりゾーンカットの存在は確認しました。'
                : '';
            traceLog = [{
                server: zoneApexInfo.currentNs,
                parent: null,
                status: 'COLOCATED_DELEGATION',
                detail: `${zoneApexInfo.zoneApex} は親ゾーンと同じ権威サーバーで提供されています。親側 referral を取得できないため、親子の NS 情報は比較できません。${dsConfirmation}`,
                nsMatch: null,
                glueMatches: null
            }];
            traceLog.push(...await checkColocatedServers(
                zoneApexInfo.zoneApex, zoneApexInfo.colocatedDelegation.serverIPs,
                zoneApexInfo.colocatedDelegation.serverNameMap, dnsResponseCache, traceDependencies
            ));
        }

        let childOnlyNs = [];
        let invalidNsNames = [];
        if (!zoneApexInfo.timedOut && zoneApexInfo.zoneApex !== '') {
            const childOnly = await traceChildOnlyServers(
                zoneApexInfo.zoneApex, traceLog, zoneApexInfo.parentNsComparison, dnsResponseCache, traceDependencies,
                !zoneApexInfo.parentDelegationUnavailable
            );
            childOnlyNs = childOnly.childOnlyNs;
            invalidNsNames = childOnly.invalidNsNames;
            traceLog.push(...childOnly.logs);
            for (const log of getChildServerLogs(traceLog)) {
                const observed = explorationLog.find(item =>
                    item.status === 'CNAME_OBSERVED' && item.authoritative === true &&
                    item.qname === zoneApexInfo.zoneApex && item.cnameOwner === zoneApexInfo.zoneApex &&
                    item.serverIp === log.server
                );
                if (!log.apexCname && observed) {
                    log.apexCname = { name: observed.cnameOwner, data: observed.cnameTarget };
                }
            }
            explorationLog.push(...await checkZoneApexCnames(
                zoneApexInfo.zoneApex, traceLog, dnsResponseCache, traceDependencies,
                zoneApexInfo.apexCheckParentLogId
            ));
        }
        // 親サーバーごとに委任先が異なる場合、traceDomain は一部のサーバーだけで SOA を比較するため、全体で比較し直す
        summarizeSoaResponses(getChildServerLogs(traceLog));

        const recordCheck = includeRecords
            ? await queryDomainRecords(domainName, zoneApexInfo.zoneApex || '', traceLog, dnsResponseCache, traceDependencies)
            : null;
        if (recordCheck) {
            recordCheck.parentDelegationUnavailable = zoneApexInfo.parentDelegationUnavailable === true;
            recordCheck.parentNsComparison = zoneApexInfo.parentNsComparison || null;
            recordCheck.parentChildNsComparison = summarizeParentChildNsMatches(traceLog, recordCheck.unavailableServers);
        }
        if (traceDependencies.queryBudget.exhausted) {
            traceLog.push({
                server: '',
                parent: null,
                status: 'QUERY_LIMIT_EXCEEDED',
                detail: `DNS メッセージ送信数が上限 (${MAX_QUERIES_PER_TRACE}) に達したため、検査を途中で打ち切りました。結果は不完全です。`,
                nsMatch: null,
                glueMatches: null
            });
        }
        const childNsComparison = summarizeChildNsRrsets(traceLog, childOnlyNs, invalidNsNames);
        const childSoaComparison = summarizeChildSoa(traceLog);
        const failedReferral = [...explorationLog].reverse().find(log =>
            ['LAME_DELEGATION_NO_NS_IP_ADDRESS', 'LAME_DELEGATION_NON_PUBLIC_ADDRESS'].includes(log.status) &&
            explorationLog.some(referral => referral.status === 'FOLLOW_DELEGATION' && referral.qname === log.qname)
        );
        const assessmentName = zoneApexInfo.zoneApex || failedReferral?.qname;
        const apexAssessment = assessmentName ? {
            name: assessmentName,
            source: zoneApexInfo.parentDelegationUnavailable ? 'COLOCATED' : 'DELEGATION',
            servers: getChildServerLogs(traceLog).map(log => ({
                server: log.server,
                serverName: log.serverName || '',
                ...(log.childOnly ? { childOnly: true } : {}),
                status: log.apexCname ? 'CNAME'
                    : log.apexCnameCheckComplete && log.childNsRrset?.length > 0 &&
                        log.soaMatch?.ownerMatch === true && isSoaMatchComplete(log.soaMatch) &&
                        normalizeDnsName(log.soaMatch.zone || '') === assessmentName
                        ? 'CONFIRMED' : 'UNCONFIRMED',
                ...(log.apexCname ? { cnameTarget: normalizeDnsName(log.apexCname.data) } : {})
            }))
        } : null;
        if (zoneApexInfo.parentDelegationUnavailable) {
            for (const comparison of [childNsComparison, childSoaComparison]) {
                if (!comparison) continue;
                comparison.reachedServersOnly = true;
            }
            for (const log of getChildServerLogs(traceLog)) {
                if (log.childNsInfo) log.childNsInfo.reachedServersOnly = true;
                if (log.soaMatch) log.soaMatch.reachedServersOnly = true;
            }
        }
        for (const log of traceLog) {
            delete log.childNsRrset;
            delete log.apexCname;
            delete log.apexCnameCheckComplete;
        }

        const result = {
            success: true,
            parentDelegationUnavailable: zoneApexInfo.parentDelegationUnavailable === true,
            parentGlueInfos: zoneApexInfo.parentGlueInfos || [],
            parentNsComparison: zoneApexInfo.parentNsComparison || null,
            childNsComparison,
            childSoaComparison,
            apexAssessment,
            ...(recordCheck ? { recordCheck } : {}),
            zoneApexLog: [...explorationLog],
            traceLog: [...traceLog]
        };
        res.json(includeRecords ? { success: true, recordCheck } : result);
    } catch (error) {
        console.error(`[trace] ${domainName}:`, error);
        if (!res.destroyed && !res.headersSent) res.status(500).json({ success: false, error: '内部エラーが発生しました。' });
    } finally {
        clearTimeout(zoneApexTimer);
        res.off('close', abortOnResponseClose);
        releaseTraceSlot();
    }
}

const app = createApp();

const HOST = '127.0.0.1';
const DEFAULT_PORT = 3001;

// 環境変数 PORT で待ち受けるポート番号を変更できる。不正な値は既定値に戻さず起動を止める。
function parsePort(value, defaultPort) {
    if (value === undefined || value === '') return defaultPort;
    const port = Number(value);
    if (!/^\d+$/.test(value) || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`Invalid PORT: ${value}`);
    }
    return port;
}

function startServer() {
    const PORT = parsePort(process.env.PORT, DEFAULT_PORT);
    const server = app.listen(PORT, HOST, () => console.log(`Server running on http://${HOST}:${PORT}`));
    server.timeout = 120000;
    return server;
}

export {
    parsePort,
    app,
    createApp,
    getMinimizedQnames,
    hasParentChildRelationship,
    isInBailiwickGlue,
    isIPv6,
    isPublicServerIP,
    getZoneApex,
    normalizeDnsName,
    normalizeUserDomain,
    queryDirectlyUDP,
    resolveServerIPs,
    summarizeRfc9471Referral,
    traceDomain,
    startServer
};
