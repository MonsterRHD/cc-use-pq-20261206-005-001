# 冷链证据网关

设备经过多个接力站时，记录可能在断线后成批补发。网关核验设备签名与区段授权，收齐封签承诺的采样，记录站点见证，并按温湿度和监测间隔判断一张运单能否交接。始发站签发单次放行凭据，目的站核销。区段争议、凭据和核销结果可按运单查询。网关为收件进度、见证、签发和核销出具可独立核实的签名回执；网关迁移到备机时，各站留存的回执用于核对恢复范围，只有受影响的运单暂停办理。

## 运行

使用 Node.js 22.23.4 和 npm 10.9.9。运行时依赖 Node 自带的 HTTP、密码学和 SQLite 模块。

```sh
npm test
npm run build
npm run acceptance
npm start -- --config ./registry.json --database ./ledger.sqlite --receipt-key ./receipt.key --port 8080
```

`npm run acceptance` 在环回地址启动服务，临时生成合成运单、站点登录凭据、设备和网关签名密钥，结束后清理数据库。日常部署应为服务配置受控的本地 SQLite 目录及限权的文件访问。服务监听 `127.0.0.1`，对外接入时由部署方提供 TLS 终止、连接限额和来源网络控制。服务依赖各站为设备与网关维持可靠时钟，凭据签发和到期使用网关时钟。

`--receipt-key` 指向网关回执签名私钥文件，内容是无填充 base64url 的 Ed25519 PKCS8 DER。第 1 代网关的私钥须与注册表 `recovery.receiptPublicKey` 对应；备机的私钥须与接管证书指定的公钥对应。私钥文件与数据库一样应由服务账户保管。

## 登记配置

注册表是 UTF-8 JSON，顶层字段为 `version`（当前为 1）、`futureSkewMs`、`maxPermitTtlMs`、`sites`、`devices`、`operators`、`shipments`、`recovery`。所有时间都是 UTC Unix 毫秒。标识符由 1 到 64 个 ASCII 字母、数字、短横线或下划线组成，首字符须是字母或数字。可运行的配置生成示例见 `samples/route.js`。

| 项目 | 字段和含义 |
| --- | --- |
| 站点 | `sites` 每项是一个站点标识符 |
| 设备 | `id` 和 `publicKey`，公钥是无填充 base64url 的 Ed25519 DER SPKI |
| 操作员 | `id`、`site`、`tokenHash`、`capabilities`。`tokenHash` 是 Bearer 凭据原文的十六进制 SHA-256，使用私下分发的高熵凭据 |
| 运单 | `id`、`policy`、`legs`。每段包含 `id`、`deviceId`、`from`、`to`、`startsAt`、`endsAt`，依运输顺序首尾相接 |
| 温控策略 | `minTemperatureMilliC`、`maxTemperatureMilliC`、`minHumidityMilliPct`、`maxHumidityMilliPct`、`maxGapMs`。温度用千分之一摄氏度，湿度用千分之一百分点 |
| 恢复 | `recovery.receiptPublicKey` 是第 1 代网关的回执公钥，`recovery.authorityPublicKey` 是接管授权机构的公钥，均为无填充 base64url 的 Ed25519 DER SPKI |

设备身份绑定公钥。每段到达站须配置 `witness`，始发站须配置 `issue`，最终到达站须配置 `redeem`。运输站点中具有 `inspect` 的操作员可读运单证据。每条运输线路的站点中须至少有一名 `recover` 操作员，用于登记接管和呈交恢复回执。运行账本绑定注册表的内容，重开时允许字段和无序清单重排。SQLite 数据库及设备私钥应由各自的服务账户保管。

## 设备消息

设备提交包含 `statement` 和 `signature` 的对象。签名文本以 `coldchain-gateway:signed-envelope:v1` 加一个换行开头，后续为以下字段顺序的紧凑 JSON：

```
protocol, shipmentId, legId, deviceId, kind, capturedAt, payload
```

`protocol` 为 `coldchain.evidence.v1`。采样的 `kind` 为 `sample`，`payload` 字段顺序为 `seq`、`temperatureMilliC`、`humidityMilliPct`。序号从零开始，最大为 4095，采样时刻允许落在区段端点。封签的 `kind` 为 `seal`，`payload` 字段顺序为 `sampleCount`、`manifest`。封签时刻不得早于区段结束，所声明的 1 到 4096 条采样覆盖从序号零开始的连续区间。

签名在完整 UTF-8 文本上使用 Ed25519，`signature` 是无填充 base64url。消息摘要是同一文本的十六进制 SHA-256。清单摘要取以下文本的 SHA-256：`coldchain-gateway:leg-manifest:v1`、换行、按序号排好的各条采样消息摘要，每条摘要后有一个换行。请求外层 JSON 的空白和对象字段顺序可不同。重复字段、超出范围的值和未知字段会被拒绝。

封签可先于采样抵达。相同消息补发沿用首次接收时间。带有效签名的同槽矛盾、封签遗漏已收采样、封签之后送来声明范围外的采样会形成首个可核验的区段争议，并关闭该区段的后续新收件。无效签名或设备越权无法修改区段状态。只有清单匹配后才评估温湿度和时间完整性，采样时刻须按序号非递减，起讫两端也计算在监测间隔内。

## 网关回执

网关为每次已保存的收件、见证、签发和核销出具签名回执，随响应的 `receipt` 字段返回，凭据查询接口另带 `receipts` 汇总。各站应留存这些回执：探头收到收件回执后即可清理缓存，目的站持签发与核销回执即可在网关切换后继续办理。回执是可以离线核实的 `{ statement, signature }` 对象，签名文本以 `coldchain-gateway:receipt:v1` 加一个换行开头，后续为紧凑 JSON，首四个字段固定为 `version`、`kind`、`generation`、`shipmentId`，其中 `version` 为 `coldchain.receipt.v1`，`generation` 是签发网关的代数。其余字段按 `kind` 依次为：

- `intake`：`legId, slot, digest, category, code, declaredCount, receivedAt`。`category` 为 `canonical` 时 `code` 为空；为 `contradiction` 时 `code` 是区段暂扣原因。封签回执槽位为 -1 且 `declaredCount` 是承诺的采样条数，采样回执的 `declaredCount` 为空。
- `review`：`legId, requestId, operator, site, sealDigest, decision, note, recordedAt`。
- `permit`：`permitId, destination, issuedBy, issuedAt, expiresAt, proofDigest`。
- `redemption`：`permitId, requestId, operator, site, redeemedAt`。

签名在完整 UTF-8 文本上使用 Ed25519，验证公钥第 1 代取自注册表 `recovery.receiptPublicKey`，更高代数取自接管证书链。重复或重试同一操作返回同一份回执。

## 接管与恢复

网关迁移到备机时，部署方用授权机构私钥签发接管证书。证书签名文本以 `coldchain-gateway:takeover:v1` 加一个换行开头，后续为字段顺序 `version, registryFingerprint, generation, authorizedAt, receiptPublicKey` 的紧凑 JSON，`version` 为 `coldchain.takeover.v1`。`POST /v1/takeover` 由具有 `recover` 权限的操作员呈交证书：代数必须逐代递增，同一代数不能登记两份不同的证书。登记后网关以新代数签发回执，`GET /v1/takeover` 返回证书链供各站核对。旧节点即使恢复连接，其在接管授权时刻之后签出的旧代数凭据也不会被新网关接受。

备机从较早的 SQLite 备份还原后，各站经 `POST /v1/shipments/S/recovery` 呈交留存的回执（每批至多 16 份）。网关逐份验证签名、代数和注册表一致性，并按内容恢复状态，逐份返回 `adopted`（新状态已入账）、`confirmed`（与账本一致）或 `conflict`（已记为待查冲突）。恢复后每张运单被分清为：

- **已核对连续**：备份与回执互相印证，运单立即恢复正常办理。
- **回执可证但未恢复原文**：收件回执证明网关曾确认某条证据，但原文不在账本中。运单状态在 `evidence.unrestored` 中列出这些槽位，区段原因记为 `evidence_unrestored`，而不是说成从未收到。探头无需重传它已被明确允许删除的数据，但备机也不能据此确认本地已恢复完整封签，运单保持暂停。等原件补齐后按原签名复核，接收时间沿用回执上的原时刻，当初的见证（可经见证回执先行收养）继续生效。
- **存在不同有效回执而尚未查清**：回执与账本、或不同回执之间矛盾（例如同一槽位两份不同的有效收件回执），记入 `recovery.pauses` 的 `receipt_conflict`，运单暂停办理等待查清。

凭据的不确定性与证据分开判定。接管时仍显示未核销、且到期时刻晚于备份高水位的旧凭据属于 `permit_uncertain`：目的站不能凭备份显示的空白领第二张，但旧单本身仍可在备机核销（接着处理这票货）；目的站带回可验证的旧核销回执时，按原时刻算成已经发生的那次交接。旧单若在备份高水位之前就已到期，则核销不可能发生，暂停自动解除，可重新签发。接管时刻之后签发的新凭据不受暂停影响。

## HTTP 接口

所有写入接口接收最多 8 KiB 的 UTF-8 `application/json`。操作员请求使用 `Authorization: Bearer …`。下表中的 `S`、`L`、`P`、`D` 分别为运单、区段、凭据标识符和消息摘要。

| 操作 | 路径 | 内容或权限 |
| --- | --- | --- |
| POST | `/v1/messages` | 签名消息。首次保存返回 201，确认已有消息返回 200，首次保存矛盾并暂扣返回 202，关闭后收到其他新消息返回 409 |
| POST | `/v1/shipments/S/legs/L/review` | 到达站见证，提供 `requestId`、`sealDigest`、`decision`（`approve` 或 `hold`）和 `note`。暂扣见证须说明理由 |
| POST | `/v1/shipments/S/permits` | 始发站申请签发，提供 `requestId` 和 `ttlMs`，最短 1000 毫秒 |
| POST | `/v1/shipments/S/permits/P/redeem` | 目的站核销，提供 `requestId` |
| POST | `/v1/takeover` | `recover` 操作员呈交接管证书，登记新代数 |
| GET | `/v1/takeover` | 当前代数与接管证书链 |
| POST | `/v1/shipments/S/recovery` | `recover` 操作员呈交留存回执，逐份返回恢复结果 |
| GET | `/v1/shipments/S` | 运单状态、当前区段缺口、阻塞原因和恢复暂停 |
| GET | `/v1/shipments/S/permits/P` | 凭据现状、签发时的固定依据、实际核销回执及两者的网关回执 |
| GET | `/v1/shipments/S/legs/L/evidence` | 按槽位读取区段原始签名证据。封签占槽位 -1 |
| GET | `/v1/shipments/S/legs/L/evidence/D` | 按消息摘要查询原始证据，包括导致暂扣的首个矛盾消息 |
| GET | `/v1/shipments/S/audit` | 按事件 ID 读取操作审计 |

见证必须绑定区段已核验的封签，且一旦登记便固定。正向见证只证明现场核验，温控或缺测违规仍会阻止整车签发。每个运单限一张可使用的凭据，凭据到期可重新申请，同一张凭据从到期时刻起无法核销。成功核销后该运单交接结束。见证、签发和核销的首次成功返回 201，同一操作员用相同请求重试返回 200。签发的重试读出原凭据的当前状态，核销的重试读出原回执。

签发时的依据包含各段封签摘要、序号清单承诺、温控结论、见证及适用策略。之后出现可核验的争议会撤销尚未核销的凭据。若交接已完成，运单保留原来核销并另记争议。分页接口接受开区间起点 `after` 和页大小 `limit`，分别返回区段槽位或审计事件 ID 类型的 `nextCursor`。在收件尚未关闭的区段，较低槽位可能在翻页后补到，需要从头重新读取或等封签核验后读取完整清单。

## 模块

`src/wire` 负责消息格式和设备、站点身份范围，以及网关回执与接管证书的线格式。 `src/chain` 负责区段拼接、争议、温控判断和见证。 `src/release` 负责签发、证明、核销、回执签发与接管恢复。 `src/local` 管理 HTTP 与 SQLite 持久化。一项造成凭据撤销的来件和相关审计在同一 SQLite 事务中保存，重启后可以凭原请求重新确认操作结果。版本 1 的旧账本在打开时自动迁移：争议与见证解除对证据表的行级引用，凭据补记签发代数。

## 离线复核

按凭据查询结果摘取 `permit` 和 `proof`，将各区段的原始证据页中的 `evidence` 数组按区段标识符归集到同一对象的 `evidence` 字段。使用签发时的可信注册表运行以下命令。

```sh
npm start -- --config ./registry.json --verify ./audit-bundle.json
```

复核程序验证原始设备签名、采样序号、清单、温控结论和已登记的见证身份，并重算签发依据摘要。签发和见证记录来自可信网关导出，摘要用于交叉复核内容。凭据当前是否可使用、是否已核销及是否存在之后到达的争议，由在线网关确认。

站点留存的网关回执也可离线核实。将 `{ statement, signature }` 放入回执文件的 `receipt` 字段，第 2 代及以上的回执还需把 `GET /v1/takeover` 返回的证书依次放入 `takeovers` 数组。使用签发时的可信注册表运行：

```sh
npm start -- --config ./registry.json --verify-receipt ./receipt-bundle.json
```

核实程序检查回执签名、接管证书链与注册表一致性，并输出回执种类、代数与运单标识。
