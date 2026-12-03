# Spec 授权：Owner 对一个 spec 引用的 7 天决定

## Status

Accepted。扩展 ADR-0011（长期授权仍是 Grant 行），保留 ADR-0009 的内联规则并
在其基础上明确一处扩展：spec 授权覆盖内联代码。

## Context

无人值守开发的工作单位是**一个 spec**（`owner/repo#N`），而不是一次命令，也常常
不是一个仓库或一台机器：同一个 spec 会由多个客户端、在多个仓库里、反复执行普通
命令和内联代码。每换一个客户端或仓库就重新发一张卡，等于把「按 spec 批准」拆成
了「按盒子批准」，Owner 的手机成了开发流程的瓶颈；而跳过审批又等于把密钥变成
长期明文。

需要一种**有边界**的免审：Owner 看过一次「这个 spec 需要哪些条目、哪些字段」，
批准后 7 天内，任何已认证客户端、任何仓库带着这个 spec 引用发来的请求，只要用到
的就是被批准的 (条目, 字段)，就不再打扰 Owner。

这与 ADR-0011 的长期授权不同。长期授权的单位是 `(repo, item, field)`，用途是
「这个仓库里可以一直用」；spec 授权不绑定仓库，也不绑定客户端，单位是
`(spec, item, field)`，用途是「这个 spec 的开发周期里可以用」。两者都是 Owner
的一次决定，而不是服务端配置，这是它们与 ADR-0009 所拒绝的「仓库 allow-list」
的根本区别。

## Decision

**spec 引用是 `owner/repo#N` 的规范小写形式。** CLI 收到大写或空白时先转小写再
校验；不合法就报错退出（用法错误码 2），不补全「infra#30」这类简写。Broker 只
接受规范形式，不合法返回 400。它是客户端自报的字符串，和 `repo` 一样可以伪造；
信任程度按 `repo` 处理。

**存储在独立的两张表里，不进 `secret_grants`。**

- `secret_spec_grants(spec, item_id, item_name, field, approval_id, decided_by,
  decided_at, expires_at, created_at, PRIMARY KEY(spec,item_id,field))`：一条
  (spec, 条目, 字段) 一行；到期 = 批准时刻 + 7 天。重复批准只延长
  （`MAX`），永远不缩短。
- `secret_spec_requests(request_id, spec, units_json, status, created_at,
  deadline, decided_at)`：`status` 为 `pending` / `approved` / `denied` /
  `timeout` / `error`，供 `spec status` 回答 `pending` / `denied`。只有
  「还没被现有 spec 授权覆盖」的单元会被记入并送去审批；请求全部已覆盖时直接
  返回批准，不再发卡。`error` 表示这次请求根本没送到 Owner（渲染/发送/写库
  失败），`spec status` 当它不存在；更早的结果照常显示。
- `item_name` 入表只是为了让 `spec status` 不依赖 vault 会话和审批历史；匹配
  始终用 `item_id`，改名不改变授权。

**API 与卡片。**

- `POST /v1/spec-approvals`：bearer 认证；body `{request_id, spec, reason?,
  items:[{name, fields:[...]}]}`。同步校验 spec、条目名（经 vault 解析成
  item_id）和字段名，未知条目或字段是 400；之后长轮询 Owner 的决定。返回
  `{approved:true, expires_at}` 或 `{approved:false, reason:"denied"|"timeout"}`。
  只为未覆盖单元发卡。
- 审批卡是新卡型「批准 spec」：写明 spec、每个条目与字段、7 天期限，以及警示
  「含任意内联代码；spec 号可自报，只放低风险条目」。只有「批准（7 天）」和
  「拒绝」两个按钮，callback 用新的 `sp:` 前缀（server 生成的 token，≤64 字节）。
  普通审批卡在请求带 spec 时多一行「来自 spec <spec>」。
- `GET /v1/spec-grants?spec=…`：返回 `approved`（未过期，含
  `remaining_seconds`）、`pending`（含 request_id 与 deadline）、`denied`
  （该单元**最近一次请求**的结果是拒绝或超时；即使旧授权仍然有效也照样列出，
  这样续签被拒能被调用方看到；之后新的批准会自然清掉它。`approved` 与
  `pending` 可以同时出现：旧授权仍然有效，同时有一个续签请求在等。超过 deadline 仍
  停在 pending 的请求（例如 Broker 重启遗留）按 timeout 处理，不进 pending；
  `error` 行两边都不进。`pending` 与 `denied` 都只看该单元**最近一次**请求
  （按插入顺序）；更早的请求不再影响当前状态（`error` 行跳过，继续看更早的
  一条）。

批准落库前会核对普通 Grant 的 `secret_grant_revocations` generation 快照：
如果发卡期间发生过 Remove，相关条目/字段的 generation 已变，这次请求整体按
失败返回，原因「条目在审批期间被删除」，不写入任何 spec 授权。

**匹配是并集，不是替代。** `RequestBroker.execute` 对每个 (item, field) 单元
分别判断：原有 Grant（exact client 或 all-clients）**或**有效 spec 授权任一覆盖
即可。全部单元覆盖才走快路径；否则照常发普通审批卡。spec 授权的到期时间取所有
命中单元里最早的那个。快路径照常记录 Sighting（静默通知），但 spec 不提供吊销
按钮，因为不存在主动吊销。

**spec 授权覆盖内联代码。** 这是对 ADR-0009 的一处明确扩展。ADR-0009 反对的是
「一张卡授权了 Owner 没读过的代码」；这里 Owner 批准的是「这个低风险条目集合在
7 天内可以配合任意内联代码使用」，卡面上写明了这一点。若不允许内联，无人值守的
开发任务在每个 `sh -c` 前仍会停下来，spec 授权的目的（无人值守）就无法成立。
补偿手段是：期限固定 7 天且自然到期、卡面警示只放低风险条目、首次使用仍发
Sighting（带完整内联代码）。

**不分客户端、不分仓库。** 这正是这个功能存在的理由；客户端与仓库仍会出现在
Sighting 和普通审批卡上，用于追溯，但不参与 spec 授权的作用域。客户端身份仍由
bearer token 认证，「任意客户端」指任何已认证客户端，不是公网。

**不做主动吊销。** 控制手段是 7 天自然到期，加上 Owner 在批准时只挑低风险条目
（与 ADR-0011 的仓库页风险提示一致）。吊销需要一张按 spec 列出全部授权、还要能
单独删行的 Owner 界面，以及 `/grants` 之外的第二个入口；在 7 天上限之内，这笔
复杂度不值得。因此 Sighting 对纯 spec 命中的通知不带按钮：一个按下去也吊销不了
任何东西的按钮，只会训练 Owner 忽略这些通知。

需要立刻切断访问时，**不要在 vault 里轮换字段值**：spec 授权按
`(spec, item_id, field)` 匹配，新值照样会下发。正确的手段是：

- 用已有的 `remove` 操作删掉该条目或字段。删除本来就会吊销指向它的 Grant，
  这里把 spec 授权一并删掉——这是删除语义的延续，不是第二个吊销入口；
- 或者停掉 Broker / 让 Broker 失去 vault 会话。

**续签窗口。** 一个单元剩余有效期不足 2 天（172800 秒）时，下一次
`POST /v1/spec-approvals` 会重新发卡；批准后到期时间重新算成「批准时刻 + 7 天」。
剩余超过 2 天的单元不发卡，接口直接回答当前最早到期时间。这样无人值守的任务
不会在跑到一半时撞上授权悬崖，也不需要把 7 天改长。

## Threat model: mistakes, not malice

和 ADR-0011 一样，`spec` 与 `repo` 都是客户端自报的，可以被伪造。一个被盗的
Client token 可以声称任意 spec，从而使用任何它知道的、仍在有效期内的 spec
授权。缓解措施：

- 仍然需要 bearer token；spec 授权只降低「同一个已认证客户端重复打扰 Owner」
  的频率，不产生匿名访问。
- 只有低风险条目应该放进 spec 授权；卡面把这一点写在按钮上方。
- 7 天硬上限；没有永久 spec 授权。
- Sighting 流记录每个新命令（含完整内联代码）由哪个客户端、在哪个仓库使用。
- 不做主动吊销是已知取舍：到期是唯一的时间边界；即时切断走 Remove（连带删除 spec 授权）或停掉 Broker。

## Relationship to ADR-0011 and ADR-0009

- 与 ADR-0011：长期授权 = `secret_grants` 里 `client_id="*"` 的
  `(repo, item, field)` 行；spec 授权 = 另一张表里的 `(spec, item, field)` 行。
  两者是不同轴上的 Owner 决定，可以同时命中；匹配取并集，到期取最早。spec 授权
  不写 `secret_grants`，也不影响 never-shorten 规则。
- 与 ADR-0009：内联权限的独立到期、静默 Sighting、只让需要点击的消息响铃都不变。
  这里只是允许「spec 授权」这一种已存在的、有限期的 Owner 决定同时覆盖内联代码，
  并把这一取舍写进卡面。
- 与 ADR-0009 拒绝的仓库 allow-list：这不是「这个仓库可以一直用这些密钥」的
  配置；单位仍是一个个具体字段，作用域是一个会过期、且由 Owner 在卡上逐次确认的
  spec 引用。没有服务端静态规则，没有仓库里的绑定文件。

## Consequences

- CLI 增加 `spec approve` / `spec status` 和 `SECRETARY_SPEC`；退出码约定为
  0 批准 / 1 拒绝或超时 / 75 未答（请求仍在 Broker 上挂到截止，用 `spec status`
  查结果）。
- `SECRETARY_SPEC` 必须进 `env -i` wrapper 的放行列表，否则 agent 在 wrapper
  里设了也不会到达 CLI。
- 旧 Broker 不认识 body 里的 `spec` 字段（会当作普通请求处理，即更严格、更多
  审批，fail closed）；新旧混跑不会放宽授权。发布仍需 Broker 与 CLI 一起升级。
- spec 授权没有 UI 列表，只有 `spec status`；不做 `/grants` 页面集成。
- 删除条目/字段会连带删除指向它的 spec 授权；轮换字段值不会。
- 7 天是硬编码常量，不提供缩短期限的配置项。测试「到期不命中」直接在 smoke 里
  改 SQLite 的 `expires_at`，而不是加一个会流入生产的开关。

## Rejected alternatives

- **复用 `secret_grants`，用合成的 repo 表示 spec。** Grant 的键包含
  caller/client/repo，spec 授权恰恰不包含这些；硬塞进去要么伪造身份，要么让
  `/grants`、never-shorten、吊销路径都开始需要理解第二种语义。独立表更小、更诚实。
- **给每个客户端单独发 spec token。** 那只是把「按盒子批准」换了个名字，解决不了
  跨仓库/跨客户端的问题，还多了一套令牌生命周期。
- **服务端配置 allow-list。** 见 ADR-0009 / ADR-0011：写在服务端的规则 Owner 批
  准时看不到，会变成第二处必须保持正确的真相。
- **永久 spec 授权。** 7 天是唯一的时间边界；永久会把这个功能的全部风险都放大到
  不可接受。
- **按 spec 提供吊销页面。** 见上；7 天上限内用 Remove 或停掉 Broker 兜底。
- **缩短期限的配置开关（如 `SPEC_GRANT_TTL_S`）。** 只为测试方便而存在，却会进
  生产；到期行为用改库验证。
