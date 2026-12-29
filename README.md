# DNS 委任チェッカー

DNS 委任の状態を調査し、委任チェーンと親子ゾーンの NS レコードや Glue 情報を確認できる Web アプリです。

用語は RFC 8499 を基本にします。「ドメイン名」は Section 2 の「1 つ以上のラベルからなる順序付きリスト」、「ドメイン」は DNS 名前空間におけるそのドメイン名を頂点とする範囲、「ゾーン」は権威情報を管理・提供する単位として使い分けます（Section 7）。ゾーンの境界は委任で決まり、ドメイン名が表す範囲と必ずしも一致しません。JPRS の説明も参照してください（[JPRS 用語辞典](https://jprs.jp/glossary/dic.html)、[JPRS「ドメイン名とは」](https://jprs.jp/related-info/domain/)、[RFC 8499 Section 2](https://www.rfc-editor.org/rfc/rfc8499.html#section-2)、[Section 7](https://www.rfc-editor.org/rfc/rfc8499.html#section-7)）。

## 公開サイト

日本語版:

<https://www.on-link.jp/dns-delegation-check/>

英語版:

<https://www.on-link.jp/dns-delegation-check/en/>

Web サイト移転時などに DNS レコードの値を確認する利用者向けページ:

<https://www.on-link.jp/dns-record-check/>

画面上部のリンクから表示言語を切り替えられます。URL の `domain` パラメーターには調査対象のドメイン名または URL を指定でき、URL の場合はホスト名を調査します。

```text
https://www.on-link.jp/dns-delegation-check/?domain=example.com
```

各ページ下部の相互リンクから移動すると、入力欄に有効なドメイン名または URL がある場合はホスト名を引き継ぎ、移動先で自動的に調査を開始します。レコード変更チェッカーの IP アドレスの期待値は引き継ぎません。入力が空または無効な場合はドメイン名を渡さず、移動先に保存された入力があれば表示します。

## 主な機能

- 指定したドメイン名を起点に DNS 委任状態を調査し、親ゾーンと子ゾーンの NS 情報を照合
- 親から委任された名前と、各委任先でのゾーン頂点の確認結果を区別して表示。権威 NS・SOA と CNAME の追加確認ができたサーバーは「頂点を確認」、対象名の権威 CNAME 応答があるサーバーは正常な頂点として成立していない状態、応答不足や非権威応答の場合は「確認不能」とします。これはサーバーごとの観測であり、未調査のサーバーを含むゾーン全体の状態を断定するものではありません。
- 委任先ごとに対象ゾーンの SOA を問い合わせ、AA フラグと SOA Owner が対象ゾーン名に一致することを確認し、権威サーバー間で SOA 内容（シリアル番号と TTL を含む）を比較。対象ゾーンの SOA がなく、AA=1 の応答の Authority セクションに別の SOA があれば、その Owner もサーバー別の検査詳細に表示します。
- 採用した in-domain Glue は、委任先から直接取得した権威応答（AA=1）と A・AAAA 別に比較します。同じアドレスを複数の NS 名が Glue に持つ場合も、NS 名ごとに比較します。タイムアウトや非権威応答は比較不能とし、その理由と、もう一方で確認できた不一致を別々に表示します。権威 NODATA・NXDOMAIN はレコードなしとして比較し、名前解決結果で権威応答を代用しません。
- 親の権威サーバー間で委任 NS RRset を比較し、各サーバーの RRset と、不在・未応答をサーバー別に表示。委任の内容（NS 名と in-domain glue）が親サーバー間で異なる場合は、どの親サーバーが返した委任先にも問い合わせ、親サーバーごとの委任（NS 名と Glue）との照合結果を委任追跡ログに表示
- 子の権威サーバー間でも対象ゾーンの NS RRset と SOA を比較し、「子の権威サーバー応答」パネルの「子サーバー間の NS 情報と SOA 情報の比較」に表示。親の委任になく子のサーバーだけが返す NS 名も名前解決して問い合わせ、比較対象に加えます（最大 16 NS 名）。子の NS レコードの値が IP アドレス形式の場合は RFC 違反として警告し、問い合わせ・比較の対象にはせず、`childNsComparison.invalidNsNames` と委任追跡ログ（`LAME_DELEGATION_INVALID_NS_NAME`）に示します。
- 親子同居により親の委任情報を取得できない場合も、探索で到達したサーバーの子ゾーン NS・SOA と IP アドレス形式の NS 名を検査します。検査対象は到達済みサーバーに限られ、新たな NS 名の名前解決・問い合わせ、全子サーバーの網羅や親子比較はできません。到達済みサーバー内の一致・不一致と、実際に応答を比較できない場合は区別して表示します。同一サーバーで子ゾーン名の権威 SOA または NS を確認できた場合に限り、もう一方の権威応答による欠落を報告します。親ゾーンの否定応答、CNAME、非権威応答やタイムアウトは欠落とみなさず、確認不能として表示します。
- 委任の不一致、DNAME、タイムアウト、通信エラーなどを診断結果として表示。CNAME が見つかっても別の根拠で検査を続けられる場合は探索ログに記録し、続けられない場合は探索を終了
- 委任乗っ取りにつながる可能性のある DNS 状態を検出し、「DNS 委任の要点」の判定と「委任の乗っ取りの危険」の一覧に表示します。対象は、NS 名のアドレス解決で TLD の SOA Owner を伴う権威 NXDOMAIN が返る場合と、委任先の権威サーバーが REFUSED や AA=0 で応答する lame delegation の場合です。いずれも DNS 応答に基づくリスク表示であり、ドメイン名の登録状態や第三者が登録・ゾーン作成できるかどうかは確認しません
- EDNS 付きの問い合わせに FORMERR を返し、EDNS なしで再試行した権威サーバーを、委任追跡ログと「検出された所見」に EDNS 非対応として表示
- 委任先 NS の冗長性（RFC 1034・RFC 2182）を、「DNS 委任の要点」と「親の権威サーバー応答」パネルに表示。NS 名が 1 つだけ、複数の NS 名が同じ IP アドレスを共有、すべての IP アドレスが同じネットワーク（IPv4 の /24、IPv6 の /48）、IPv4 アドレスまたは IPv6 アドレスの一方だけの場合に警告します。NS 名ごとに取得した IP アドレス（取得できなければ親の Glue に含まれる IP アドレス）を使い、追加の問い合わせは行いません。IP アドレスも Glue もない NS 名や、A・AAAA の一部を権威応答で確認できなかった NS 名がある場合は、確認が不完全であることを示し、ネットワークの分散と IPv4・IPv6 の有無は判定しません。判定バナーは変えません
- 委任先の権威サーバーに TCP でも SOA を問い合わせ（RFC 7766・RFC 9210）、委任追跡ログのチップ、「検出された所見」（`TCP_NOT_RESPONDING`）、「DNS 委任の要点」に結果を表示。UDP の問い合わせと並行して、UDP の応答キャッシュは使わずにサーバーごとに 1 回だけ TCP で問い合わせます。UDP で応答しない場合や REFUSED を返す場合も確認します
- ゾーン頂点探索と委任追跡の結果をツリー形式で表示。委任追跡ログでは、サーバーごとの検査結果と判定理由をチップにまとめ、親・子の権威サーバー応答の該当箇所へリンクします。
- 「DNS 委任の要点」に、親サーバー間の委任先 NS 名と Glue アドレスを別々に表示。前者は委任先 NS 名の集合、後者は同じ NS 名に対応する A/AAAA アドレスを親サーバー間で比較します。NS のアドレス、親子間の NS 名の照合、SOA、「調査に影響した要因」、所見も表示します。採用しなかった sibling glue などが解決結果と食い違う場合は、判定バナーは変えず、NS のアドレスの項目だけ警告にします
- 「親の権威サーバー応答」パネルに NS 名の集合比較と、委任 NS 名ごとのアドレス照合表を表示し、各列の意味を表の前に説明します。親の応答のうちその NS 名を返した台数と、Glue の比較対象となる台数は区別して表示します。「照合・名前解決の結果」列は、親の Glue と取得した IP アドレスの照合や、名前解決の結果を示します。各サーバーの ADDITIONAL SECTION は折りたたんだ生データとして表示し、内容が同一のサーバーは 1 つの表にまとめる
- TLD 名を入力した場合は、ルートゾーンからの委任状態を確認。親（ルート）サーバーとして問い合わせるのは `a.root-servers.net` の IPv4・IPv6 アドレスだけのため、親サーバー間の委任 NS RRset と Glue の比較も、この 2 つの応答で行います
- IPv4 / IPv6 に対応し、DNS 応答を短時間キャッシュ

## 動作の概要

1. TLD から入力名へラベルを一段ずつ増やして NS を問い合わせます。親サーバーから委任 NS が返ると、利用可能な Glue または NS 名の名前解決で得た IP アドレスを使って委任先へ進みます。最初に委任を返した親サーバーの委任先で IP アドレスを得られない場合は、内容の異なるほかの親サーバーの委任を使います。
2. 入力名までに見つかった最も深い委任先をゾーン頂点とします。中間の名前に委任がなくても探索を続け、入力名自体に委任がない場合は、見つかった直近の委任ゾーンを対象にします。
3. 委任先ごとに対象ゾーンの SOA が AA=1 で返り、SOA Owner が対象ゾーン名と一致することを確認します。MNAME / RNAME、シリアル番号、各タイマー値、SOA レコード TTL が委任先間で一致するかも表示します。親の委任 NS と、子が権威応答で返した対象ゾーン頂点の NS を集合として照合し、順序・大文字小文字・末尾のドット・重複は無視します。不一致の場合は「親のみ」「子のみ」の差分を別々に表示します。親の Glue と NS ホスト名から解決した IP アドレスも比較します。
4. 委任応答の A / AAAA レコードは RFC 9471 / RFC 9499 に基づいて分類します。strict-glue 方針により、sibling glue と unrelated アドレスは追跡先に使わず、該当する NS 名を名前解決します。分類結果と追跡先への採用可否は分けて表示します。
5. UDP 応答が切り詰められた場合は TCP で再試行し、EDNS 非対応サーバーには EDNS を無効にして再試行します。委任追跡で EDNS なしで再試行したサーバーは、EDNS 非対応として表示します。
6. 親の各権威サーバーが返した委任 NS RRset と、子の各権威サーバーが返した対象ゾーンの apex NS RRset をそれぞれ比較します。大文字小文字・末尾のドット・順序を無視した集合として一致を判定し、各親サーバーについて対象ゾーンの委任 NS RRset が応答にない場合は、そのサーバー名と欠落内容を対応づけて表示します。応答がないサーバーは比較から除外して応答数とともに表示します。子サーバー間で異なる NS 名は「子の権威サーバー応答」の「権威 NS RRset」に表示します。親サーバー間で委任の内容（NS 名と in-domain glue）が異なる場合は、内容ごとに 1 台ずつ親サーバーから委任先をたどり、どの親サーバーが返した委任先にも問い合わせます。複数の親サーバーが返す委任先は、最初に返した親サーバーの下で NS と SOA を問い合わせて表示し、ほかの親サーバーの下では、その親サーバーの委任（NS 名と Glue）との照合結果だけを表示します。照合には、検査内で取得済みの NS・A/AAAA 応答をそのまま使い、まだ問い合わせていない NS 名の A/AAAA だけを追加で問い合わせます。
7. Glue 情報は親の権威サーバーごとに表示し、表は名前、内容の順に自然順で並べて OPT レコードを除外します。

## 判定結果

画面には、主に次のステータスが表示されます。

| ステータス | 意味 |
| --- | --- |
| `DELEGATED` | 親サーバーから次の委任先 NS を取得した |
| `SUCCESS` | 権威サーバーが応答し、比較対象の委任情報が一致した |
| `COLOCATED_DELEGATION` | 親子ゾーンが同じ権威サーバーで提供され、親側の委任情報を比較できない |
| `COLOCATED_ZONE_CHECK` | 親子同居の探索で到達したサーバーに子ゾーンの NS・SOA を問い合わせた |
| `COLOCATED_ZONE_INCOMPLETE` | 親子同居の到達済みサーバーで NS または SOA を判定できなかった。応答内容はログに表示する |
| `ZONE_CANDIDATE_FOUND` | 親の委任などを根拠に検査対象の名前を選択した。正常な頂点の確認を意味しない |
| `LAME_DELEGATION_CNAME` | 委任先が対象名の権威 CNAME を返し、同じ NS 応答に対象名の NS がなかった |
| `LAME_DELEGATION_NOT_MATCH` | 親子間で NS 情報または IP アドレスが一致しない |
| `GLUE_COMPARISON_INCOMPLETE` | A・AAAA の一部または全部で権威応答が得られず、確認できた Glue の差分もない。SOA の不一致が確認された場合はそちらを主ステータスにし、Glue の比較結果は別に表示する |
| `LAME_DELEGATION_NO_APEX_NS` | 対象ゾーンの NS 問い合わせに権威応答はあったが Answer セクションは空だった（SOA の結果は別に表示） |
| `LAME_DELEGATION_NO_ZONE` | 紹介応答が応答元自身または追跡済みサーバーを指している |
| `LAME_DELEGATION_NO_AUTHORITY_SOA` | 委任先が対象ゾーン名の SOA を AA=1 で返さない |
| `LAME_DELEGATION_SOA_OWNER_MISMATCH` | SOA Owner が対象ゾーン名と一致しない。対象ゾーンの登録状態や存在そのものを判定するものではない |
| `LAME_DELEGATION_SOA_MISMATCH` | 権威サーバー間で SOA 内容（シリアル番号と TTL を含む）が一致しない |
| `SOA_COMPARISON_INCOMPLETE` | SOA データが不足しており、権威サーバー間で比較できない |
| `LAME_DELEGATION_NO_AUTHORITY_NS` | 委任応答の AUTHORITY セクションに NS レコードがない、または委任先の Answer セクションに対象名の NS がない |
| `LAME_DELEGATION_NO_NS_IP_ADDRESS` | 委任先 NS の IP アドレスを取得できず、ゾーン頂点探索や委任追跡を続けられない。子の権威サーバーだけが返す NS 名のアドレスを取得できず、問い合わせできない場合も含む |
| `LAME_DELEGATION_NON_PUBLIC_ADDRESS` | 委任先にグローバルユニキャストではないアドレスが含まれているため、問い合わせを行わない |
| `LAME_DELEGATION_TIMEOUT` | 委任追跡の NS または SOA 問い合わせがタイムアウトした（詳細は下記）。別途実施する TCP 応答確認だけの失敗では、このステータスにならない |
| `LAME_DELEGATION_MAX_DEPTH` | 委任チェーンが追跡上限に達した |
| `NETWORK_ERROR` | DNS 通信または応答の処理中にエラーが発生した |
| `UNEXPECTED_RESPONSE` | ゾーン頂点探索または委任追跡で予期しない DNS 応答を受け取った（SERVFAIL など） |
| `QUERY_LIMIT_EXCEEDED` | 1 回の検査で送信できる DNS メッセージ数の上限に達した |
| `ZONE_APEX_LOOKUP_TIMEOUT` | ゾーン頂点の探索が 30 秒以内に完了しなかった |
| `CNAME_FOUND` | ゾーン頂点探索中の名前で CNAME が見つかり、ほかに探索を続ける根拠がないため終了した |
| `CNAME_OBSERVED` | CNAME を検出したが、別の根拠で探索を続けた。ゾーン頂点の CNAME は「検出された所見」にも表示する |
| `DNAME_FOUND` | DNAME が見つかり、ゾーン頂点を確定できなかった |
| `EDNS_NOT_SUPPORTED` | 権威サーバーが EDNS 付きの問い合わせに FORMERR を返し、EDNS なしで再試行した（「検出された所見」にだけ表示し、ログのステータスは変えない） |
| `TCP_NOT_RESPONDING` | 委任先の権威サーバーが TCP での SOA の問い合わせに応答しなかった（「検出された所見」にだけ表示し、ログのステータスは変えない） |

ゾーン頂点探索では、問い合わせエラーや SERVFAIL などを警告として記録し、別の応答を使って探索を続けます。委任追跡では、問い合わせたサーバーからの NOERROR 以外の応答を警告し、正常な委任応答として扱いません。

### CNAME が見つかった場合

- 問い合わせ名に一致する委任 NS（Authority）または権威応答の頂点 NS（Answer）があれば、その NS を使って探索を続けます。委任先で CNAME が返った場合も、親の委任を使って検査を続けます。
- NS が得られない場合、問い合わせ名と所有者が一致する権威 SOA を確認します。NS 応答に該当する SOA がなければ SOA を問い合わせ、その Answer に該当する権威 SOA があれば頂点の根拠にします。親からの委任が確認できない場合、親子の NS 比較はできません。参照先や上位ゾーンの SOA、非権威応答は頂点の根拠にしません。
- 該当する NS・SOA がなくても、上位ゾーンを特定できていればその委任を検査します。中間ラベルの CNAME で探索を止めず、入力名まで調べます。これらの場合、CNAME は `CNAME_OBSERVED` として探索ログに記録します。CNAME の参照先は追跡せず、先頭ラベルを削る再試行も行いません。
- 委任先が対象名自身の CNAME を権威応答した場合は、そのサーバーでは正常なゾーン頂点として成立していないことを表示します。頂点に必須の SOA・NS と CNAME は共存できません（RFC 2181 §10.1）。NS・SOA・CNAME のいずれの照会で得られた権威 CNAME も使用し、応答コードが NXDOMAIN の場合も観測を保持します。DNAME による合成 CNAME は除外します。通常のホスト名の CNAME は探索ログにのみ表示します。
- 検査対象の選択後、CNAME を追加照会します。追加照会のエラーは探索ログの NS 照会と同じ階層に表示し、探索中の SOA 照会を含む別の問い合わせで権威 CNAME が確認できた場合はその所見も保持します。委任追跡でそのサーバーを再確認できなかった場合も、探索中の所見を表示します。
- 探索を続ける根拠がない場合は `CNAME_FOUND` で終了します。入力名自身の CNAME で親ゾーンが確認できる場合、ブラウザーは従来どおり先頭ラベルを一つ削って一度だけ再調査します。CNAME の参照先を追跡する動作ではありません。
- 再試行した場合、「検出された所見」に元の入力名で CNAME が見つかったことと、削除したラベル・再試行先を表示します。再試行結果を表示する場合、初回調査の各ログのステータスと詳細は「初回調査ログ」に別途表示し、通信エラーや委任先 NS の名前解決の失敗・詳細も確認できます。再試行が通信エラーなどで失敗した場合は初回結果と失敗理由を表示します。入力欄に表示される名前は元の入力名のままです。

### 委任追跡のタイムアウトと TCP 応答確認

- `LAME_DELEGATION_TIMEOUT` は、委任追跡の NS 問い合わせ、または NS に応答した後の SOA 問い合わせのタイムアウトを示します。SOA がタイムアウトしても、ほかの判定結果が主ステータスに優先される場合は、SOA の詳細にタイムアウトを表示します。
- 通常は UDP を送信し、応答がなければ 1 秒後と 3 秒後に再送し、5 秒でタイムアウトします。「UDP 送信: 3 回」は初回と再送 2 回の合計です。UDP 応答が切り詰められた（TC=1）場合は同じ問い合わせを TCP に切り替えるため、UDP 応答があっても TCP のタイムアウトでこのステータスになることがあります。送信回数は TCP への切り替え前の UDP の回数です。
- 「キャッシュした結果を再利用」は、同じ検査内で、同じサーバー・問い合わせ名・種類などに対する以前の結果を再利用したことを示します。タイムアウト結果は通常 2 秒間保持され、表示された UDP の送信回数は元の問い合わせの回数であり、再利用時に新たに送信した回数ではありません。
- 「TCP で応答なし」チップは、委任先に対する別の TCP SOA 問い合わせの結果です。委任追跡のタイムアウト判定とは独立しており、両方の失敗は必要ありません。TCP 応答確認に失敗しても、追跡の NS・SOA 問い合わせが成功すれば `LAME_DELEGATION_TIMEOUT` にはなりません。

## 必要な環境

- Node.js 18 以降（`.nvmrc` では Node.js 22 を指定）
- アプリケーションサーバーから DNS サーバーへ UDP/TCP の 53 番ポートで接続できるネットワーク

## セットアップと起動

`.nvmrc` に合わせる場合は、nvm で Node.js をインストールして使用します。

```bash
nvm install
nvm use
```

リポジトリのルートで依存パッケージをインストールし、サーバーを起動します。

DNS の名前解決ライブラリ `dns-self-resolver` は、詳細な NS 名前解決 API `resolveServerIPsDetailed` を利用できる Git タグ `v1.11.0` に固定しています。実通信では `cacheScope` を指定し、ライブラリの NS アドレスキャッシュを検査をまたいで共有します。このキャッシュは、探索の起点となる `a.root-servers.net` のアドレス解決で使います。委任先 NS 名の解決には `resolveServerIPsDetailed` を使い、循環依存の経路を確認するため、ライブラリの NS アドレスキャッシュは使いません。その解決結果は、CNAME などの診断情報と一緒にアプリ側のキャッシュに保存し、TTL の範囲内で別の検査にも再利用します（循環依存を観測した結果は保存しません）。送信予算、referral 分類と `in-domain-only` 方針、および非公開アドレスのみの最終回答を TTL 内は再問い合わせせず診断に利用する動作も維持しています。

`getZoneApex` 本体はアプリに残し、referral の名前関係の判定と NS ごとのアドレス候補の生成だけ共通 API を利用します。ゾーン探索は問い合わせ名に一致する委任 NS（`queryNamePolicy: 'exact'`）、診断追跡は親子関係のある NS（`related`）を採用し、どちらも `requireBelowServerZone: false` で既存の診断範囲を維持します。`in-domain-only`、A/AAAA の複数候補、glue のない NS の個別自己解決、宛先拒否・循環の診断は変更していません。ルート・入れ子の NS 自己解決は引き続きライブラリ既定の厳密な referral 判定を使います。

```bash
npm ci
npm start
```

VS Code でデバッグを開始する場合も、事前に `npm ci` を実行してください。ブランチ切り替えや更新後に `resolveServerIPsDetailed` がエクスポートされていないというエラーが出た場合は、`npm ci` でロックファイルに記録された依存関係を入れ直してください。

WSL2 を使う場合は、リポジトリを Windows 側ではなく Linux ファイルシステム上に配置し、Ubuntu のターミナルからコマンドを実行してください。

サーバーは `127.0.0.1:3001` で待ち受けます。ポート番号は環境変数 `PORT` で変更できます (例: `PORT=3011 npm start`)。ブラウザーで <http://localhost:3001/> を開いてください。PM2 を使う場合は、起動用の `server.js` を指定します。

```bash
pm2 start server.js --name dns-delegation-check
pm2 save
```

nginx をリバースプロキシとして使う場合は、Node.js サーバーがループバックで待ち受ける構成を維持してください。クライアントの IP アドレスの判定に `X-Forwarded-For` を使うため、アプリはループバックからの転送だけを信頼します。

```nginx
location / {
   proxy_pass http://127.0.0.1:3001;
   proxy_set_header Host $host;
   proxy_set_header X-Real-IP $remote_addr;
   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   proxy_set_header X-Forwarded-Proto $scheme;
}
```

### FreeBSD (rc.d)

FreeBSD 向けの rc.d スクリプトを `FreeBSD/rc.d/dns_delegation_check` に用意しています。アプリケーションを `/usr/local/www/dns-delegation-check` に配置し、スクリプトを `/usr/local/etc/rc.d/` にコピーして有効にします。

DNS レコード変更チェックの静的ページは `dns-record-check/index.html` にあります。Nginx で `/dns-record-check/` を公開する場合は、このディレクトリを `alias` の対象にし、`/dns-record-check/api/` を Node.js の `/api/` にプロキシしてください。ページは `./api/record-check` を呼び出します。

```sh
cp FreeBSD/rc.d/dns_delegation_check /usr/local/etc/rc.d/
chmod 555 /usr/local/etc/rc.d/dns_delegation_check
sysrc dns_delegation_check_enable=YES
service dns_delegation_check start
```

ポート番号などの環境変数は、`/etc/rc.conf` の `dns_delegation_check_env` に空白区切りで指定します。rc.subr が、指定した環境変数を設定してから起動します。

```sh
sysrc dns_delegation_check_env="PORT=3001"
service dns_delegation_check restart
```

| rc.conf の変数 | 既定値 | 内容 |
| --- | --- | --- |
| `dns_delegation_check_env` | (なし) | 起動時に設定する環境変数 (`PORT`) |
| `dns_delegation_check_chdir` | `/usr/local/www/dns-delegation-check` | アプリケーションのディレクトリ |
| `dns_delegation_check_node` | `/usr/local/bin/node` | Node.js の実行ファイル |
| `dns_delegation_check_script` | `server.js` | 起動するスクリプト |
| `dns_delegation_check_log` | `/var/log/dns_delegation_check.log` | ログファイル |
| `dns_delegation_check_pidfile` | `/var/run/dns_delegation_check.pid` | PID ファイル |

## テスト

テストは `test/` にあります。委任判定と API のテストは固定応答を使うため、外部 DNS やネットワークの状態に依存しません。DNS ライブラリの統合テストでは、プロセス内の簡易 DNS サーバーを使って UDP/TCP の通信を確認します。

```bash
npm test
```

## 使い方

1. 「調査するドメイン名または URL」にドメイン名か URL を入力します。
2. 「調査を開始」をクリックします。
3. 「DNS 委任の要点」で全体の判定と、項目ごとの結果を確認します。項目をクリックすると該当するパネルへ移動します。
4. 「ゾーン頂点探索ログ」は、問題がなければ折りたたまれています。開くと、探索した名前の流れ（`. → jp 委任 → co.jp 委任なし …`、ゾーン頂点を強調）が先頭に表示され、サーバー別のログはその下に畳まれています。「委任追跡ログ」のチップから、アドレスの採用理由や NS の名前解決詳細は「親の権威サーバー応答」で、親子間の NS 名の差分や Glue・SOA の検査詳細は「子の権威サーバー応答」で確認できます。全サーバーで同一の子の NS RRset と SOA は最初の 1 件だけ展開し、2 件目以降は「上と同一」と表示します。不一致の項目は、すべてのサーバーで最初から開いています。

委任先への NS・SOA 問い合わせがタイムアウトした場合は「調査に影響した要因」に表示します。送信数の上限で NS の名前解決を試みなかった場合は、アドレス照合表と概要で「名前解決未実施」と表示します。ゾーン頂点探索で委任の有無を確認できなかった名前は「未判定」と表示します。

調査を開始したドメイン名はブラウザーの `localStorage` に保存され、次回表示時に復元されます。URL に `domain` パラメーターがある場合は、その値を優先します。

ドメイン名のほか、`https://example.com/path` のような URL も入力できます。URL の場合はホスト名だけを調査し、パスやクエリは使用しません。
`_acme-challenge.example.com` のようにアンダースコアを含む DNS 名も調査できます。正規化後の各ラベルに使える文字は英数字・ハイフン・アンダースコアです。

## API

### `POST /api/trace`

指定したドメイン名を起点に DNS 委任を調査します。

リクエストの JSON キーは既存の API 名に合わせて `domain` としていますが、値は調査対象のドメイン名です。

リクエスト例:

```http
POST /api/trace
Content-Type: application/json

{"domain":"example.com"}
```

成功時は、検査対象名とサーバー別の頂点確認 `apexAssessment`、ゾーン頂点探索ログ `zoneApexLog`、委任追跡ログ `traceLog`、親サーバーごとの応答 `parentGlueInfos`、親サーバー間の委任 NS RRset 比較 `parentNsComparison`、子サーバー間の NS RRset 比較 `childNsComparison`、子サーバー間の SOA 比較 `childSoaComparison` を含む JSON を返します。親の委任にない子のみの NS は、`childNsComparison.childOnlyNs` と、各サーバーの `childOnly: true` で示します。

```json
{
  "success": true,
  "parentDelegationUnavailable": false,
  "parentGlueInfos": [],
  "parentNsComparison": null,
  "childNsComparison": null,
  "childSoaComparison": null,
  "apexAssessment": null,
  "zoneApexLog": [],
  "traceLog": []
}
```

`apexAssessment` は検査対象を選べなかった場合は `null`、それ以外は `name`、根拠の `source`（`DELEGATION` または親子同居の `COLOCATED`）、`servers` を持ちます。親の委任が確認できても委任先に問い合わせられなかった場合は、委任された名前と空の `servers` を返します。各サーバーは `server`、`serverName`、`status` を持ち、子のみの NS なら `childOnly: true` も付きます。`status` は、対象名の権威 NS と必要な項目が揃った SOA があり、CNAME 追加照会に他ゾーンの SOA を含まない空の権威 Answer が返った `CONFIRMED`、対象名の権威 CNAME が観測された `CNAME`、それ以外の `UNCONFIRMED` です。`CNAME` には `cnameTarget` が付きます。`CONFIRMED` は取得した応答に基づく判定で、ゾーン全体が RFC に適合することの保証ではありません。

ログの各項目に含まれる照合結果 `nsMatch`、`glueMatches` の各要素、`soaMatch` は、`success` と、画面表示に使う構造化フィールドで構成されます。画面は日本語・英語とも、これらのフィールドから表示文を組み立てます。

| フィールド | 主なキー |
| --- | --- |
| `nsMatch` | `parentNs`、`childNs`（正規化・ソート済みの NS 名）、`cached` |
| `glueMatches` | そのサーバーのアドレスを Glue に持つ NS 名ごとの照合結果の配列（委任の NS の順。同じアドレスを複数の NS 名が Glue に持つ場合も、すべての NS 名を含む）。各要素は `nsName`、`parentIps`、`childIps`（比較できた権威 A/AAAA のみ。両方とも比較不能なら `null`）、`status`（`MATCH`、`MISMATCH`、`INCOMPLETE`、`MISMATCH_INCOMPLETE`）、`records`（A/AAAA 別のアドレス、判定、比較不能の `error` または権威否定応答の `negative`） |
| `soaMatch` | `zone`、SOA Owner の `owner` と `ownerMatch`、`record`（Owner を含む。Owner 不一致の場合も受信した内容を保持し、権威サーバー間の比較には含めない）、`cached`、`comparisonStatus`、`comparedCount`、`totalCount`。SOA を問い合わせて確認できなかった場合は `failure`（`status`、`detail`）。NOERROR 応答を受信して確認できなかった場合（AA=0、SOA なし、Owner 不一致）は `authoritative`、`soaPresent` も含む（タイムアウトや NOERROR 以外の応答では含まない）。AA=1 の応答の Answer に SOA がなく、Authority に対象外の SOA がある場合は、その Owner の一覧 `otherAuthoritySoaOwners` も含む |

### `POST /api/record-check`

委任探索とゾーン頂点確認に続けて、入力名そのものを各到達済み権威サーバーに問い合わせます。リクエストは `/api/trace` と同じ `{"domain":"www.example.com"}` 形式です。成功時は `success` と `recordCheck` を含む JSON を返します。

`recordCheck` は入力名 `name`、ゾーン頂点 `zoneApex`、照会した `queryTypes`（A・AAAA・NS・SOA・CNAME）、問い合わせ対象の `queriedServerCount`、サーバー別の `servers` を含みます。各レコード結果には応答コード `rcode`、権威応答かどうか `authoritative`、状態 `status`、Answer の `answers`（Owner、値、TTL）を含みます。問い合わせできなかったサーバーは `unavailableServers` に理由とともに含み、全サーバー・全タイプの応答を確認できなかった場合は `incomplete: true` です。照会は委任探索と同じ問い合わせ数上限・中断処理を共有します。

この確認は、通常の名前解決で使われるキャッシュ DNS サーバー（フルサービスリゾルバー）を経由せず、検査地点から見える権威 DNS サーバー（対象ゾーンの情報を管理するサーバー）の応答を表示します。各サーバーの NS 回答の下には、参考としてゾーン頂点の親の委任 NS 名を表示します。親サーバー間で委任が異なる場合は回答元ごとに区別し、取得できない場合も示します。入力名がゾーン頂点でない場合、入力名への NS 回答と親の委任は対象が異なります。CNAME の参照先は追跡せず、入力名の A/AAAA RRset と期待値の照合は画面側で行います。親子間の NS 名が一致しない場合や十分に確認できない場合は「先に確認したい項目」に表示します。不一致の場合は全体の判定も警告にし、ゾーン頂点の親子 NS の比較元と、共通・親のみ・子のみの名前、比較できなかったサーバーを表示します。取得結果に基づく表示であり、移転完了や設定の正しさは判定しません。API の `parentChildNsComparison.groups` は実際に比較した親子 NS 名と各回答元をまとめ、子のみの NS を調べる際に親の委任を合わせて比較した場合は `combinedParentDelegations: true` を付けます。`unconfirmedServers` は比較できなかった接続先です。専用ページは同じ API をページ相対の `/dns-record-check/api/record-check` から呼び出します。

親の Glue を採用せず名前解決した NS 名について、ゾーン頂点探索と委任追跡のログには `nsAddressResolutions`（`nsName`、`resolvedIps`、`status`、CNAME の場合は `canonicalName`、NXDOMAIN の場合は不在を答えたゾーンの `nxdomainZone`）が含まれます。ゾーン頂点探索のログでは、追跡先に採用しなかった親サーバーの委任で試した名前解決の結果も含め、各結果に委任を返した親サーバーの `referralServer` を付けます。アドレス照合表とログでは、権威 `NXDOMAIN`、A・AAAA ともに権威 `NODATA`、その他の探索失敗（`FAILED`）、別名（`CNAME`）を区別します。別名は参照先を表示し、取得できたアドレスを使う既存の追跡動作は維持します。`resolvedIps` は解決した IP アドレスの配列で、未取得なら空配列、送信数の上限で未実施（`SKIPPED`）なら `null` です。

名前解決で見つかった CNAME は AA=0 でも表示し、別の親サーバーで Glue を採用した場合も Glue の判定と別に表示します。A・AAAA の両方が確定し、TTL を確認できた解決結果は、診断情報とともに TTL の範囲内で別の検査にも再利用します。

アドレス照合には対象ゾーンの委任で得た名前解決結果だけを使用します。委任追跡で Glue を採用した NS 名（`traceLog` の `adoptedGlueNsNames`）は、子の権威応答が得られなくても、ゾーン頂点探索中の名前解決結果で代用しません。照合に使わない結果からも、CNAME や循環依存の警告は表示します。

NS 名の解決で循環依存を観測した場合は、`nsAddressResolutions` または `childNsComparison.childOnlyNs` に `circularDependencies`（経路ごとの `{ zone, nsName }` の配列）を追加します。画面には経路と、アドレスを取得できたかどうかを表示します。観測した経路だけが対象で、Glue や先に成功した候補があれば循環は観測されないことがあります。循環を観測した結果は、経路を次回の検査で確認し直すため、検査間ではキャッシュしません。

本ツール独自のリスク判定では、NS 名のアドレス解決結果が権威 `NXDOMAIN` で、`nxdomainZone`（否定応答の SOA Owner）が TLD（ラベルが 1 つのゾーン）の場合に注意を表示します。これは「その NS 名の問い合わせが、TLD を示す SOA Owner を含む権威 NXDOMAIN になった」という DNS 上の観測です。登録状態、登録期限、第三者が登録可能かどうかは確認せず、調査対象として入力したドメイン名自体が存在しないという意味でもありません。登録状態はレジストリなどで別途確認してください。

委任先の権威サーバーが対象ゾーンの NS 問い合わせに REFUSED、または AA=0 で応答した場合は、委任追跡ログの項目に `lameDelegation`（`REFUSED` または `NOT_AUTHORITATIVE`）を含めます。これは対象ゾーンを権威提供していない応答の記録であり、DNS 事業者が第三者によるゾーン作成を許すかどうかは確認しません。子の権威サーバーだけが返す NS 名にも同じ判定を適用します。

委任追跡で、NS または SOA の問い合わせに FORMERR が返り、EDNS なしで再試行したサーバーのログには `ednsFallback: true` を含めます。

委任先の権威サーバーのログには、TCP での SOA の問い合わせ結果を `tcpCheck`（応答があれば `{ "success": true }`、なければ `success: false` と `error`）として含めます。送信数の上限に達したなどで確認できなかった場合は含めません。

委任追跡ログでは、ほかの親サーバーの下で問い合わせ済みの委任先を、この親サーバーの委任との照合だけの項目として示し、`alreadyTracedUnder`（NS と SOA の応答を表示した親サーバーの `server`、`serverName`）を含めます。この項目の照合結果は `nsMatch` と `glueMatches` だけで、SOA の確認や子サーバー間の比較には含めません。

ゾーン頂点探索ログ `zoneApexLog` の各項目には、そのとき調べていた名前 `qname` が含まれます（`ZONE_CANDIDATE_FOUND` では検査対象の名前。探索全体のタイムアウトを示す `ZONE_APEX_LOOKUP_TIMEOUT` では `null`）。画面は、これを使って探索の流れを名前ごとにまとめます。CNAME を検出したログには、問い合わせ名（`qname`）とは別にレコード所有者 `cnameOwner` と参照先 `cnameTarget` も含まれます。自動再試行は `cnameOwner` が入力名と一致する場合に限ります。

| HTTP ステータス | 発生条件 |
| --- | --- |
| `400` | ドメイン名が不正、またはリクエスト形式が不正 |
| `413` | リクエスト本文が 1 KB を超過 |
| `429` | クライアントごとのレート制限（1 分間に 10 件）に到達 |
| `503` | 同時実行数の上限（全体 8 件、クライアントごとに 2 件）に到達 |
| `500` | サーバー内部でエラーが発生 |

不正なドメイン名への `400` 応答は `{"error":"..."}`、その他のエラー応答は `{"success":false,"error":"..."}` 形式です。`429` と `503` には再試行の目安を示す `Retry-After` ヘッダーも含まれます。エラー応答に内部の詳細情報は含まれません。

## セキュリティ対策

- **内部ネットワークへの問い合わせ防止（SSRF 対策）**: 委任先 NS の Glue や名前解決で得た IP アドレスが、グローバルユニキャストではない場合は問い合わせず、`LAME_DELEGATION_NON_PUBLIC_ADDRESS` として記録します。この制限は TCP への再試行を含む DNS 問い合わせ先に適用されます。
  宛先判定は `dns-self-resolver` の `isPublicDnsServerAddress` を選択して共通化しています。IPv6 は `2000::/3` 内から特殊用途範囲と `%` 付きアドレスを除外し、入れ子の NS 名前解決にも同じポリシーを適用します。
  `resolveServerIPs` の `includeBlockedAddresses` を使い、拒否された最終アドレスも診断に残します。解決途中の宛先制限は緩めず、拒否された glue が候補上限を占有しないようにします。
- **送信数の制限**: 1 回の検査につき DNS メッセージを最大 1000 回送信します。ゾーン頂点探索、委任追跡、Glue 比較の A/AAAA 取得、TCP での応答確認、入れ子の NS 自己解決で同じ `dns-self-resolver` の `queryBudget` を共有し、EDNS / 0x20 再送と TCP フォールバックも数えます。キャッシュ利用と同一検査内で合流した問い合わせの重複は数えません。1001 回目の送信を拒否すると `QUERY_LIMIT_EXCEEDED` を記録し、結果が不完全であることを示します。バイト数や OS による TCP 再送の制限ではありません。1 referral あたり最大 32 個の NS アドレス、自己解決の探索量・深さ・時間・同時実行数の既存制限も維持します。
- **レート・同時実行制限**: クライアントごとに 1 分間 10 件、同時 2 件まで、サーバー全体で同時 8 件までです。アプリはループバックからの転送だけを信頼するため、リバースプロキシから適切な `X-Forwarded-For` を設定してください。
- **HTTP セキュリティヘッダー**: CSP、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` などを付与し、`X-Powered-By` は返しません。
- **XSS 対策**: DNS 応答由来の文字列は HTML として挿入せず、DOM のテキスト API で表示します。

## 構成

- `index.html`: 入力画面、結果表示、ブラウザー側の API 呼び出し
- `dns-delegation-check.js`: Express サーバー、DNS 問い合わせ、委任追跡、API
- `server.js`: Express サーバーの起動スクリプト
- `package.json`: 依存パッケージ、実行スクリプト、ES Modules 設定

## 注意事項

- DNS 問い合わせは利用者の端末ではなく、アプリケーションサーバーから実行されます。
- ゾーン頂点探索は 30 秒、個々の DNS 通信は 5 秒でタイムアウトします。UDP は応答がなければ 1 秒後と 3 秒後に再送し、一時的なパケットロスを無応答と誤判定しにくくしています。ブラウザーから接続が切断された場合も、サーバーは進行中の DNS 問い合わせを中断します。HTTP サーバーのタイムアウトは 120 秒です。
- DNS サーバーの応答やネットワーク環境によっては、設定に問題がなくても通信エラーやタイムアウトが発生することがあります。
- 診断対象 referral の採用方針と、glue のない NS 名を自己解決する方針は別です。後者は従来どおりライブラリ既定の `strict`（ルート referral の TLD NS アドレスを利用）を維持しています。
- 調査対象への問い合わせが、ネットワークおよび運用上許可されていることを確認して利用してください。
