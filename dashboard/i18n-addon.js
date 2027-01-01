/* Atomic-Lab C2 Console — runtime i18n addon. Default locale: zh-CN. */
(function () {
  'use strict';
  const LANGS = [['zh-CN','简体中文'],['en','English'],['ja','日本語'],['ko','한국어'],['ru','Русский'],['es','Español']];
  const SUPPORTED = LANGS.map(x => x[0]);

  /* Source strings are the original zh-CN UI text (some pure English technical labels are keyed by themselves). */
  const EN = {
    "Operations":"Operations","Control":"Control","C2 Operations Center":"C2 Operations Center",
    "总览 Overview":"Overview","受控节点 Agents":"Agents","任务 Tasks":"Tasks","传播 Propagation":"Propagation","攻击 Attack":"Attack","任务控制台 Console":"Task Console",
    "LOCAL TIME":"LOCAL TIME","刷新":"Refresh","C2 ONLINE":"C2 ONLINE","C2 OFFLINE":"C2 OFFLINE","CONNECTING":"CONNECTING",
    "Atomic-Lab 控制中心 · 实时态势":"Atomic-Lab Command Center · Live Situational Awareness","已注册终端与在线状态":"Registered endpoints and online status",
    "任务账本 · 租约 · 幂等上报":"Task ledger · leases · idempotent reporting","凭据传播 · 横向移动 · 自动投递":"Credential propagation · Lateral movement · Auto delivery",
    "Agent 内置 DDoS / 压力测试向量 · 仅隔离靶场":"Agent built-in DDoS / stress vectors · Isolated lab only","向受控节点下发操作":"Dispatch operations to controlled nodes",
    "在线 Agent":"Agents Online","任务成功":"Tasks Succeeded","传播作业":"Propagation Jobs","受感染资产":"Infected Assets","在线节点":"Online Nodes","实时活动":"Live Activity","最近任务":"Recent Tasks",
    "LIVE":"LIVE","● streaming":"● streaming","查看全部 →":"View all →","＋ 下发任务":"＋ Dispatch Task",
    "暂无 Agent 注册":"No agents registered","暂无任务":"No tasks","暂无传播作业":"No propagation jobs","暂无压测任务":"No stress tasks","暂无日志":"No logs","该筛选条件下没有任务":"No tasks match this filter",
    "所有通过 TLS/ATM2 网关注册的 Agent。绿色为在线，灰色为历史离线记录；可对在线节点直接下发 ping / telemetry / 只读检查任务。":"All Agents registered via the TLS/ATM2 gateway. Green = online, gray = historical offline record. Online nodes accept ping / telemetry / read-only check tasks directly.",
    "Agents":"Agents","Agent":"Agent","国家/地区":"Country / Region","状态":"Status","版本":"Version","最后心跳":"Last heartbeat","快捷操作":"Quick actions",
    "任务队列 Tasks":"Task Queue","C2 下发给 Agent 的任务账本。点击任意行查看完整 payload / result JSON。任务由 Agent 轮询租约执行并幂等上报。":"Task ledger dispatched by C2 to Agents. Click any row to view full payload / result JSON. Agents poll leases, execute, and report idempotently.",
    "任务队列":"Task Queue","全部":"All","成功":"Succeeded","进行中":"Active","失败/取消":"Failed/Cancelled","任务 ID":"Task ID","类型":"Type","目标":"Target","创建时间":"Created","结果摘要":"Result summary",
    "任务详情":"Task Details","尝试":"Attempts","创建":"Created",
    "Worker 通过 mTLS RPC 领取的传播作业。credential 模式：SSH/Telnet 登录 → 上传投递物 → 远端 sha256 校验 → nohup 启动 → Agent 注册上线。":"Propagation jobs leased by Workers over mTLS RPC. credential mode: SSH/Telnet login → upload payload → remote sha256 verify → nohup start → Agent registers online.",
    "Worker 状态":"Worker Status","允许范围 (fail-closed)":"Allowed scope (fail-closed)","投递物":"Payload","▶ 启动 Worker":"▶ Start Worker","■ 停止":"■ Stop","新建传播作业":"New Propagation Job",
    "作业名称 Name":"Job Name","模式 Mode":"Mode","目标 CIDR":"Target CIDR","端口 Ports":"Ports","协议 Protocol":"Protocol","并发 Concurrency":"Concurrency",
    "可选 targets（host:port，逗号分隔）":"Optional targets (host:port, comma-separated)","插件 IDs（exploit/auto）":"Plugin IDs (exploit/auto)","可选 artifact 路径提示":"Optional artifact path hint",
    "留空则由 CIDR+端口展开":"Leave empty to expand from CIDR + ports","留空则用 Worker 本地 -artifact；通常无需填写":"Leave empty to use Worker local -artifact; usually not needed",
    "credential — 凭据登录传播":"credential — Credential login propagation","exploit — 漏洞插件利用":"exploit — Vulnerability plugin exploitation","auto — 探测+利用+传播":"auto — Discover + exploit + propagate",
    "exploit 模式仅检测（check_only=true，不实际利用；取消勾选才会启用 Exploit 阶段）":"Exploit mode: check only (check_only=true, no actual exploitation; uncheck to enable the Exploit stage)",
    "＋ 创建传播作业":"＋ Create Propagation Job","传播 / Worker 输出":"Propagation / Worker Output","// 等待创建作业或启动 Worker…":"// Waiting for a job to be created or Worker started…","Worker 日志尾部":"Worker log tail","// worker.log 暂无输出":"// worker.log has no output yet",
    "Mode":"Mode","Worker":"Worker","CIDR":"CIDR","Ports / Protocol":"Ports / Protocol","no stats":"no stats",
    "通过 C2 HTTPS API":"via C2 HTTPS API","下发。仅对隔离实验 VM 使用；请求由本机面板后端携带 Bearer Token 转发，Token 不出现在浏览器。":" dispatched. For isolated lab VMs only; this local panel backend forwards the request with the Bearer token, and the token is never exposed to the browser.",
    "下发任务":"Dispatch Task","目标 Agent":"Target Agent","任务类型":"Task Type",
    "ping — 心跳应答":"ping — heartbeat reply","telemetry — 系统信息":"telemetry — system info","noop — 空操作":"noop — no operation","local_privesc_check — 只读提权面检查":"local_privesc_check — read-only privilege escalation surface check",
    "persist_status — 查询持久化状态":"persist_status — query persistence status","evasion_check — 反分析环境检查":"evasion_check — anti-analysis environment check","harvest_credentials — 凭据采集（实验）":"harvest_credentials — credential harvesting (lab)","custom — 自定义类型…":"custom — custom type…",
    "自定义任务类型":"Custom task type","target_selector 会自动带上所选 Agent；payload 可为空对象 {}。破坏性/后渗透任务需 Agent 以":"target_selector is filled with the selected Agent automatically; payload may be an empty object {}. Destructive / post-exploit tasks require the Agent to be started with",
    "启动。":" to run.","清空":"Clear","⚡ 下发任务":"⚡ Dispatch Task","C2 响应":"C2 Response","// 等待下发任务…":"// Waiting to dispatch a task…",
    "LAB ONLY":"LAB ONLY","DDoS / 压测参数":"DDoS / Stress Parameters","执行 Agent":"Executing Agent","向量 Vector":"Vector","HTTP / 应用层":"HTTP / Application layer","L3/L4 直接洪泛":"L3/L4 Direct floods","协议专用 UDP":"Protocol-specific UDP",
    "http — HTTP/1.1 请求洪泛":"http — HTTP/1.1 request flood","slowloris — 慢速头部耗尽":"slowloris — slow header exhaustion","slowpost — RUDY 慢速 body":"slowpost — RUDY slow body","tcp — TCP 数据洪泛":"tcp — TCP data flood","udp — UDP 数据泛洪":"udp — UDP datagram flood","syn — TCP SYN 洪泛（Linux raw/root）":"syn — TCP SYN flood (Linux raw/root)","dnsq — DNS 随机查询洪泛":"dnsq — random DNS query flood","teamspeak — TS3 状态查询":"teamspeak — TS3 status query","vse — Valve A2S_INFO 查询":"vse — Valve A2S_INFO query","raknet — RakNet Unconnected Ping":"raknet — RakNet Unconnected Ping","raknet-handshake — RakNet OpenConnectionRequest1":"raknet-handshake — RakNet OpenConnectionRequest1","openvpn — OpenVPN HardReset":"openvpn — OpenVPN HardReset",
    "通过":"Via","任务调用 Agent 内置的":"task calls the Agent's built-in","压测引擎。所有向量强制要求":"stress engine. Every vector requires","白名单（fail-closed），目标必须是白名单内的 IP 字面量/URL；仅用于隔离靶场。":"allow-list (fail-closed); targets must be IP literals / URLs inside the allow-list. For isolated labs only.",
    "目标 Targets":"Targets","（非 http：逗号分隔 IP:PORT；http：完整 URL，多个用逗号分隔）":"(non-http: comma-separated IP:PORT; http: full URLs, comma-separated)","允许范围 Allowed CIDRs":"Allowed CIDRs",
    "fail-closed：目标不在范围内 Agent 直接拒绝。":"fail-closed: Agent rejects any target outside scope.","保护 IP Protected IPs（可选）":"Protected IPs (optional)","留空表示不额外保护":"Leave empty for no extra protection",
    "并发 Concurrency（1–256）":"Concurrency (1–256)","持续秒数 Duration（≤300）":"Duration seconds (≤300)","最大尝试 Max Requests（≤10,000,000）":"Max Requests (≤10,000,000)","限速 Rate（次/秒，0=不限）":"Rate (ops/sec, 0=unlimited)",
    "Payload 大小（udp/tcp/http body/slowpost 分片）":"Payload size (udp/tcp/http body/slowpost chunk)","slowpost 上限 256；协议专用向量填 0 用固定报文。":"slowpost max 256; set 0 for protocol-specific fixed packets.","HTTP Method（仅 http）":"HTTP Method (http only)","超时 Timeout（ms）":"Timeout (ms)","选项":"Options","Randomize headers（http）":"Randomize headers (http)",
    "Agent 需带":"Agent must be started with","（vm-persist-1 已启用）。":" (enabled on vm-persist-1).","需要 Linux + root/CAP_NET_RAW。请只打白名单内的实验 VM；公网/真实局域网目标会被 Scope 拒绝。":" requires Linux + root/CAP_NET_RAW. Only hit lab VMs in the allow-list; public Internet / real LAN targets are rejected by Scope.",
    "⚡ 开始压测":"⚡ Start Stress Test","压测响应":"Stress Response","// 等待下发压测任务…":"// Waiting to dispatch a stress task…","攻击任务记录（type=attack）":"Attack task history (type=attack)","向量":"Vector","耗时":"Duration","Attempts / Sent / Errors":"Attempts / Sent / Errors",
    "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size 作为 body 大小。":"HTTP/1.1 request flood: enter full URLs (e.g. http://127.0.0.1:8080/); method / randomize / payload_size (body size) supported.",
    "慢速头部：每个连接每 3 秒补一行头，占住服务端 worker。目标为 IP:PORT。":"Slow headers: each connection adds one header line every 3 seconds to hold server workers. Target is IP:PORT.",
    "RUDY 慢速 POST：声明 1 GiB Content-Length，每 2 秒滴灌 payload_size 字节（1–256）。":"RUDY slow POST: declares 1 GiB Content-Length and dribbles payload_size bytes (1–256) every 2 seconds.",
    "TCP 数据洪泛：建立连接后持续写入随机数据，真实源地址，纯 Go 无需 raw。":"TCP data flood: opens connections and writes random data continuously, real source address, pure Go with no raw sockets.",
    "UDP 随机载荷洪泛：payload_size 为每包字节数（默认 512）。":"UDP random-payload flood: payload_size is bytes per datagram (default 512).",
    "TCP SYN 洪泛：Linux raw socket 发 40 字节 SYN，不完成握手，需 root/CAP_NET_RAW，仅 IPv4。":"TCP SYN flood: Linux raw socket sends 40-byte SYN without completing handshake; needs root/CAP_NET_RAW, IPv4 only.",
    "DNS 随机查询洪泛：向目标 53 端口发送随机 QNAME 的 A 查询（非固定后缀水刑）。":"Random DNS query flood: sends random-QNAME A queries to target port 53 (not fixed-suffix water torture).",
    "TeamSpeak 3 状态查询 UDP 包；payload_size 填 0 使用固定报文；可选校验响应。":"TeamSpeak 3 status query UDP packet; set payload_size to 0 for the fixed packet; optional response validation.",
    "RakNet Unconnected Ping（Minecraft/游戏服常用）；payload_size 填 0。":"RakNet Unconnected Ping (common in Minecraft / game servers); set payload_size to 0.",
    "RakNet OpenConnectionRequest1 实验向量；payload_size 填 0。":"RakNet OpenConnectionRequest1 experimental vector; set payload_size to 0.",
    "OpenVPN HardReset 包；payload_size 填 0。":"OpenVPN HardReset packet; set payload_size to 0.",
    "Valve Source Engine A2S_INFO 查询（CS/求生之路等）；payload_size 填 0。":"Valve Source Engine A2S_INFO query (CS / Left 4 Dead etc.); set payload_size to 0.",
    "ONLINE":"ONLINE","OFFLINE":"OFFLINE","online":"online","offline":"offline","succeeded":"succeeded","failed":"failed","completed":"completed","assigned":"assigned","cancelled":"cancelled","pending":"pending","running":"running","error":"error","unknown":"unknown","ok":"ok",
    "数据已刷新":"Data refreshed","Worker 启动失败":"Failed to start Worker","停止失败":"Failed to stop","Worker 当前未运行":"Worker is not running","请选择在线 Agent 并填写任务类型":"Select an online Agent and enter a task type","Payload 不是合法 JSON:":"Payload is not valid JSON:",
    "没有在线 Agent 可执行压测":"No online Agent available for stress test","请填写目标 Target":"Enter a target","allowed_cidrs 必填（fail-closed）":"allowed_cidrs is required (fail-closed)","slowpost 的 payload_size 必须在 1–256":"slowpost payload_size must be within 1–256",
    "Agent 注册上线":"Agent registered online","Agent 断开连接":"Agent disconnected","TLS 握手失败":"TLS handshake failed","C2 服务已启动":"C2 services started","实验室策略已加载":"Lab policy loaded","制品库已启用":"Artifact store enabled","心跳":"Heartbeat",
    "▶ 启动 Worker":"▶ Start Worker"
  };

  const JA = {
    "Operations":"運用","Control":"制御","C2 Operations Center":"C2 オペレーションセンター",
    "总览 Overview":"概要 Overview","受控节点 Agents":"制御ノード Agents","任务 Tasks":"タスク Tasks","传播 Propagation":"伝播 Propagation","攻击 Attack":"攻撃 Attack","任务控制台 Console":"タスクコンソール Console",
    "LOCAL TIME":"ローカル時刻","刷新":"更新","C2 ONLINE":"C2 オンライン","C2 OFFLINE":"C2 オフライン","CONNECTING":"接続中",
    "Atomic-Lab 控制中心 · 实时态势":"Atomic-Lab コントロールセンター · リアルタイム状況","已注册终端与在线状态":"登録済み端末とオンライン状態",
    "任务账本 · 租约 · 幂等上报":"タスク台帳 · リース · 冪等報告","凭据传播 · 横向移动 · 自动投递":"認証情報伝播 · 横展開 · 自動配信","Agent 内置 DDoS / 压力测试向量 · 仅隔离靶场":"Agent 内蔵 DDoS / 負荷試験ベクター · 隔離ラボ専用","向受控节点下发操作":"制御ノードへ操作を送信",
    "在线 Agent":"オンライン Agent","任务成功":"成功タスク","传播作业":"伝播ジョブ","受感染资产":"侵害済み資産","在线节点":"オンラインノード","实时活动":"リアルタイム活動","最近任务":"最近のタスク","查看全部 →":"すべて表示 →",
    "＋ 下发任务":"＋ タスク送信","＋ 创建传播作业":"＋ 伝播ジョブ作成","＋ Dispatch Task":"＋ タスク送信","暂无 Agent 注册":"登録された Agent はありません","暂无任务":"タスクはありません","暂无传播作业":"伝播ジョブはありません","暂无压测任务":"負荷試験タスクはありません","暂无日志":"ログはありません","该筛选条件下没有任务":"このフィルターに一致するタスクはありません",
    "Agents":"エージェント","Agent":"エージェント","国家/地区":"国 / 地域","状态":"状態","版本":"バージョン","最后心跳":"最終ハートビート","快捷操作":"クイック操作","任务 ID":"タスク ID","类型":"種類","目标":"ターゲット","创建时间":"作成時刻","结果摘要":"結果概要","任务详情":"タスク詳細","尝试":"試行","创建":"作成",
    "任务队列 Tasks":"タスクキュー","任务队列":"タスクキュー","全部":"すべて","成功":"成功","进行中":"実行中","失败/取消":"失敗/取消",
    "Worker 状态":"Worker 状態","允许范围 (fail-closed)":"許可範囲 (fail-closed)","投递物":"配信物","▶ 启动 Worker":"▶ Worker 起動","■ 停止":"■ 停止","新建传播作业":"新規伝播ジョブ",
    "作业名称 Name":"ジョブ名","模式 Mode":"モード","目标 CIDR":"ターゲット CIDR","端口 Ports":"ポート","协议 Protocol":"プロトコル","并发 Concurrency":"並列度","可选 targets（host:port，逗号分隔）":"任意 targets（host:port、カンマ区切り）","插件 IDs（exploit/auto）":"プラグイン IDs（exploit/auto）","可选 artifact 路径提示":"任意 artifact パスヒント",
    "留空则由 CIDR+端口展开":"空欄なら CIDR+ポートから展開","留空则用 Worker 本地 -artifact；通常无需填写":"空欄なら Worker ローカルの -artifact を使用。通常は不要",
    "credential — 凭据登录传播":"credential — 認証情報ログインによる伝播","exploit — 漏洞插件利用":"exploit — 脆弱性プラグインによる悪用","auto — 探测+利用+传播":"auto — 探索+悪用+伝播",
    "exploit 模式仅检测（check_only=true，不实际利用；取消勾选才会启用 Exploit 阶段）":"exploit モードは検出のみ（check_only=true、実際の悪用なし。チェックを外すと Exploit 段階を有効化）",
    "传播 / Worker 输出":"伝播 / Worker 出力","// 等待创建作业或启动 Worker…":"// ジョブ作成または Worker 起動待ち…","Worker 日志尾部":"Worker ログ末尾","// worker.log 暂无输出":"// worker.log 出力なし",
    "Mode":"モード","Ports / Protocol":"ポート / プロトコル","no stats":"統計なし",
    "下发任务":"タスク送信","目标 Agent":"対象 Agent","任务类型":"タスク種別","ping — 心跳应答":"ping — ハートビート応答","telemetry — 系统信息":"telemetry — システム情報","noop — 空操作":"noop — 何もしない","local_privesc_check — 只读提权面检查":"local_privesc_check — 読み取り専用の権限昇格面チェック","persist_status — 查询持久化状态":"persist_status — 永続化状態を照会","evasion_check — 反分析环境检查":"evasion_check — 解析回避環境チェック","harvest_credentials — 凭据采集（实验）":"harvest_credentials — 認証情報収集（実験）","custom — 自定义类型…":"custom — カスタム種別…","自定义任务类型":"カスタムタスク種別",
    "清空":"クリア","⚡ 下发任务":"⚡ タスク送信","C2 响应":"C2 応答","// 等待下发任务…":"// タスク送信待ち…","LAB ONLY":"ラボ専用",
    "DDoS / 压测参数":"DDoS / 負荷試験パラメータ","执行 Agent":"実行 Agent","向量 Vector":"ベクター","HTTP / 应用层":"HTTP / アプリケーション層","L3/L4 直接洪泛":"L3/L4 直接フラッド","协议专用 UDP":"プロトコル固有 UDP",
    "http — HTTP/1.1 请求洪泛":"http — HTTP/1.1 リクエストフラッド","slowloris — 慢速头部耗尽":"slowloris — 低速ヘッダー枯渇","slowpost — RUDY 慢速 body":"slowpost — RUDY 低速ボディ","tcp — TCP 数据洪泛":"tcp — TCP データフラッド","udp — UDP 数据泛洪":"udp — UDP データグラムフラッド","syn — TCP SYN 洪泛（Linux raw/root）":"syn — TCP SYN フラッド（Linux raw/root）","dnsq — DNS 随机查询洪泛":"dnsq — ランダム DNS クエリフラッド","teamspeak — TS3 状态查询":"teamspeak — TS3 ステータス照会","vse — Valve A2S_INFO 查询":"vse — Valve A2S_INFO 照会",
    "目标 Targets":"ターゲット","（非 http：逗号分隔 IP:PORT；http：完整 URL，多个用逗号分隔）":"（http 以外：IP:PORT をカンマ区切り、http：完全な URL をカンマ区切り）","允许范围 Allowed CIDRs":"許可 CIDR","fail-closed：目标不在范围内 Agent 直接拒绝。":"fail-closed：範囲外のターゲットは Agent が拒否。","保护 IP Protected IPs（可选）":"保護 IP（任意）","留空表示不额外保护":"空欄なら追加保護なし",
    "并发 Concurrency（1–256）":"並列度（1–256）","持续秒数 Duration（≤300）":"継続秒数（≤300）","最大尝试 Max Requests（≤10,000,000）":"最大試行 Max Requests（≤10,000,000）","限速 Rate（次/秒，0=不限）":"レート制限（回/秒、0=無制限）","Payload 大小（udp/tcp/http body/slowpost 分片）":"Payload サイズ（udp/tcp/http body/slowpost チャンク）","slowpost 上限 256；协议专用向量填 0 用固定报文。":"slowpost 上限 256。プロトコル固有ベクターは 0 で固定パケット。","HTTP Method（仅 http）":"HTTP メソッド（http のみ）","超时 Timeout（ms）":"タイムアウト（ms）","选项":"オプション","Randomize headers（http）":"ヘッダーをランダム化（http）",
    "⚡ 开始压测":"⚡ 負荷試験開始","压测响应":"負荷試験の応答","// 等待下发压测任务…":"// 負荷試験タスク送信待ち…","攻击任务记录（type=attack）":"攻撃タスク履歴（type=attack）","向量":"ベクター","状态":"状態","耗时":"所要時間",
    "数据已刷新":"データを更新しました","ONLINE":"オンライン","OFFLINE":"オフライン","online":"オンライン","offline":"オフライン","succeeded":"成功","failed":"失敗","completed":"完了","assigned":"割当済み","cancelled":"キャンセル","pending":"待機中","running":"実行中","error":"エラー","unknown":"不明","ok":"OK"
  };

  const KO = {
    "Operations":"운용","Control":"제어","C2 Operations Center":"C2 운영 센터","总览 Overview":"개요 Overview","受控节点 Agents":"제어 노드 Agents","任务 Tasks":"작업 Tasks","传播 Propagation":"전파 Propagation","攻击 Attack":"공격 Attack","任务控制台 Console":"작업 콘솔 Console",
    "LOCAL TIME":"현지 시간","刷新":"새로고침","C2 ONLINE":"C2 온라인","C2 OFFLINE":"C2 오프라인","CONNECTING":"연결 중",
    "Atomic-Lab 控制中心 · 实时态势":"Atomic-Lab 제어 센터 · 실시간 상황","已注册终端与在线状态":"등록된 단말 및 온라인 상태","任务账本 · 租约 · 幂等上报":"작업 원장 · 임대 · 멱등 보고","凭据传播 · 横向移动 · 自动投递":"자격 증명 전파 · 측면 이동 · 자동 배포","Agent 内置 DDoS / 压力测试向量 · 仅隔离靶场":"Agent 내장 DDoS / 부하 테스트 벡터 · 격리 실험실 전용","向受控节点下发操作":"제어 노드에 작업 전송",
    "在线 Agent":"온라인 Agent","任务成功":"성공한 작업","传播作业":"전파 작업","受感染资产":"감염 자산","在线节点":"온라인 노드","实时活动":"실시간 활동","最近任务":"최근 작업","查看全部 →":"전체 보기 →","＋ 下发任务":"＋ 작업 전송","＋ 创建传播作业":"＋ 전파 작업 생성","＋ Dispatch Task":"＋ 작업 전송",
    "暂无 Agent 注册":"등록된 Agent가 없습니다","暂无任务":"작업이 없습니다","暂无传播作业":"전파 작업이 없습니다","暂无压测任务":"부하 테스트 작업이 없습니다","暂无日志":"로그가 없습니다","该筛选条件下没有任务":"이 필터에 맞는 작업이 없습니다",
    "Agents":"에이전트","Agent":"에이전트","国家/地区":"국가 / 지역","状态":"상태","版本":"버전","最后心跳":"마지막 하트비트","快捷操作":"빠른 작업","任务 ID":"작업 ID","类型":"유형","目标":"대상","创建时间":"생성 시간","结果摘要":"결과 요약","任务详情":"작업 상세","尝试":"시도","创建":"생성",
    "任务队列 Tasks":"작업 대기열","任务队列":"작업 대기열","全部":"전체","成功":"성공","进行中":"진행 중","失败/取消":"실패/취소",
    "Worker 状态":"Worker 상태","允许范围 (fail-closed)":"허용 범위 (fail-closed)","投递物":"배포물","▶ 启动 Worker":"▶ Worker 시작","■ 停止":"■ 중지","新建传播作业":"새 전파 작업","作业名称 Name":"작업 이름","模式 Mode":"모드","目标 CIDR":"대상 CIDR","端口 Ports":"포트","协议 Protocol":"프로토콜","并发 Concurrency":"동시성",
    "可选 targets（host:port，逗号分隔）":"선택 targets (host:port, 쉼표 구분)","插件 IDs（exploit/auto）":"플러그인 IDs (exploit/auto)","可选 artifact 路径提示":"선택 artifact 경로 힌트","留空则由 CIDR+端口展开":"비워 두면 CIDR+포트로 확장","留空则用 Worker 本地 -artifact；通常无需填写":"비워 두면 Worker 로컬 -artifact 사용. 보통 불필요",
    "credential — 凭据登录传播":"credential — 자격 증명 로그인 전파","exploit — 漏洞插件利用":"exploit — 취약점 플러그인 악용","auto — 探测+利用+传播":"auto — 탐지+악용+전파",
    "exploit 模式仅检测（check_only=true，不实际利用；取消勾选才会启用 Exploit 阶段）":"exploit 모드는 검사만 수행(check_only=true, 실제 악용 없음; 체크 해제 시 Exploit 단계 활성화)",
    "传播 / Worker 输出":"전파 / Worker 출력","// 等待创建作业或启动 Worker…":"// 작업 생성 또는 Worker 시작 대기 중…","Worker 日志尾部":"Worker 로그 끝부분","// worker.log 暂无输出":"// worker.log 출력 없음",
    "Mode":"모드","Ports / Protocol":"포트 / 프로토콜","no stats":"통계 없음","下发任务":"작업 전송","目标 Agent":"대상 Agent","任务类型":"작업 유형",
    "ping — 心跳应答":"ping — 하트비트 응답","telemetry — 系统信息":"telemetry — 시스템 정보","noop — 空操作":"noop — 빈 작업","local_privesc_check — 只读提权面检查":"local_privesc_check — 읽기 전용 권한 상승면 점검","persist_status — 查询持久化状态":"persist_status — 지속성 상태 조회","evasion_check — 反分析环境检查":"evasion_check — 분석 회피 환경 점검","harvest_credentials — 凭据采集（实验）":"harvest_credentials — 자격 증명 수집 (실험)","custom — 自定义类型…":"custom — 사용자 지정 유형…","自定义任务类型":"사용자 지정 작업 유형",
    "清空":"지우기","⚡ 下发任务":"⚡ 작업 전송","C2 响应":"C2 응답","// 等待下发任务…":"// 작업 전송 대기 중…","LAB ONLY":"실험실 전용","DDoS / 压测参数":"DDoS / 부하 테스트 매개변수","执行 Agent":"실행 Agent","向量 Vector":"벡터","HTTP / 应用层":"HTTP / 애플리케이션 계층","L3/L4 直接洪泛":"L3/L4 직접 플러드","协议专用 UDP":"프로토콜 전용 UDP",
    "http — HTTP/1.1 请求洪泛":"http — HTTP/1.1 요청 플러드","slowloris — 慢速头部耗尽":"slowloris — 느린 헤더 고갈","slowpost — RUDY 慢速 body":"slowpost — RUDY 느린 본문","tcp — TCP 数据洪泛":"tcp — TCP 데이터 플러드","udp — UDP 数据泛洪":"udp — UDP 데이터그램 플러드","syn — TCP SYN 洪泛（Linux raw/root）":"syn — TCP SYN 플러드 (Linux raw/root)","dnsq — DNS 随机查询洪泛":"dnsq — 무작위 DNS 쿼리 플러드","teamspeak — TS3 状态查询":"teamspeak — TS3 상태 조회","vse — Valve A2S_INFO 查询":"vse — Valve A2S_INFO 조회",
    "目标 Targets":"대상","（非 http：逗号分隔 IP:PORT；http：完整 URL，多个用逗号分隔）":"(비 http: IP:PORT 쉼표 구분; http: 전체 URL, 쉼표 구분)","允许范围 Allowed CIDRs":"허용 CIDR","fail-closed：目标不在范围内 Agent 直接拒绝。":"fail-closed: 범위 밖 대상은 Agent가 즉시 거부.","保护 IP Protected IPs（可选）":"보호 IP (선택)","留空表示不额外保护":"비워 두면 추가 보호 없음","并发 Concurrency（1–256）":"동시성 (1–256)","持续秒数 Duration（≤300）":"지속 시간(초, ≤300)","最大尝试 Max Requests（≤10,000,000）":"최대 시도 Max Requests (≤10,000,000)","限速 Rate（次/秒，0=不限）":"속도 제한 (회/초, 0=무제한)","Payload 大小（udp/tcp/http body/slowpost 分片）":"Payload 크기 (udp/tcp/http body/slowpost 청크)","slowpost 上限 256；协议专用向量填 0 用固定报文。":"slowpost 최대 256; 프로토콜 전용 벡터는 0이면 고정 패킷.","HTTP Method（仅 http）":"HTTP 메서드 (http 전용)","超时 Timeout（ms）":"시간 초과 (ms)","选项":"옵션","Randomize headers（http）":"헤더 무작위화 (http)","⚡ 开始压测":"⚡ 부하 테스트 시작","压测响应":"부하 테스트 응답","// 等待下发压测任务…":"// 부하 테스트 작업 전송 대기 중…","攻击任务记录（type=attack）":"공격 작업 기록 (type=attack)","向量":"벡터","状态":"상태","耗时":"소요 시간",
    "数据已刷新":"데이터를 새로고침했습니다","ONLINE":"온라인","OFFLINE":"오프라인","online":"온라인","offline":"오프라인","succeeded":"성공","failed":"실패","completed":"완료","assigned":"할당됨","cancelled":"취소됨","pending":"대기 중","running":"실행 중","error":"오류","unknown":"알 수 없음","ok":"OK"
  };

  const RU = {
    "Operations":"Операции","Control":"Управление","C2 Operations Center":"Центр управления C2","总览 Overview":"Обзор","受控节点 Agents":"Агенты","任务 Tasks":"Задачи","传播 Propagation":"Распространение","攻击 Attack":"Атака","任务控制台 Console":"Консоль задач",
    "LOCAL TIME":"МЕСТНОЕ ВРЕМЯ","刷新":"Обновить","C2 ONLINE":"C2 В СЕТИ","C2 OFFLINE":"C2 НЕ В СЕТИ","CONNECTING":"ПОДКЛЮЧЕНИЕ",
    "Atomic-Lab 控制中心 · 实时态势":"Центр управления Atomic-Lab · Ситуационная осведомлённость","已注册终端与在线状态":"Зарегистрированные узлы и онлайн-статус","任务账本 · 租约 · 幂等上报":"Журнал задач · аренда · идемпотентные отчёты","凭据传播 · 横向移动 · 自动投递":"Распространение учётных данных · Боковое перемещение · Автодоставка","Agent 内置 DDoS / 压力测试向量 · 仅隔离靶场":"Встроенные DDoS / нагрузочные векторы Agent · Только изолированная лаборатория","向受控节点下发操作":"Отправка операций на подконтрольные узлы",
    "在线 Agent":"Агенты онлайн","任务成功":"Успешные задачи","传播作业":"Задания распространения","受感染资产":"Заражённые активы","在线节点":"Узлы онлайн","实时活动":"Активность в реальном времени","最近任务":"Последние задачи","查看全部 →":"Показать все →","＋ 下发任务":"＋ Выдать задачу","＋ 创建传播作业":"＋ Создать задание","＋ Dispatch Task":"＋ Выдать задачу",
    "暂无 Agent 注册":"Нет зарегистрированных агентов","暂无任务":"Задач нет","暂无传播作业":"Нет заданий распространения","暂无压测任务":"Нет нагрузочных задач","暂无日志":"Логов нет","该筛选条件下没有任务":"Нет задач по этому фильтру",
    "Agents":"Агенты","Agent":"Агент","国家/地区":"Страна / регион","状态":"Статус","版本":"Версия","最后心跳":"Последний heartbeat","快捷操作":"Быстрые действия","任务 ID":"ID задачи","类型":"Тип","目标":"Цель","创建时间":"Создано","结果摘要":"Сводка результата","任务详情":"Детали задачи","尝试":"Попытки","创建":"Создано",
    "任务队列 Tasks":"Очередь задач","任务队列":"Очередь задач","全部":"Все","成功":"Успешные","进行中":"Активные","失败/取消":"Ошибки/Отмена",
    "Worker 状态":"Статус Worker","允许范围 (fail-closed)":"Разрешённая область (fail-closed)","投递物":"Доставляемый файл","▶ 启动 Worker":"▶ Запустить Worker","■ 停止":"■ Остановить","新建传播作业":"Новое задание распространения","作业名称 Name":"Имя задания","模式 Mode":"Режим","目标 CIDR":"Целевой CIDR","端口 Ports":"Порты","协议 Protocol":"Протокол","并发 Concurrency":"Параллелизм",
    "可选 targets（host:port，逗号分隔）":"Необязательные targets (host:port через запятую)","插件 IDs（exploit/auto）":"ID плагинов (exploit/auto)","可选 artifact 路径提示":"Необязательный путь artifact","留空则由 CIDR+端口展开":"Оставьте пустым для развёртывания по CIDR + портам","留空则用 Worker 本地 -artifact；通常无需填写":"Оставьте пустым для локального -artifact Worker; обычно не требуется",
    "credential — 凭据登录传播":"credential — распространение через вход с учётными данными","exploit — 漏洞插件利用":"exploit — Эксплуатация плагинами уязвимостей","auto — 探测+利用+传播":"auto — Обнаружение + эксплуатация + распространение",
    "exploit 模式仅检测（check_only=true，不实际利用；取消勾选才会启用 Exploit 阶段）":"Режим exploit: только проверка (check_only=true, без реальной эксплуатации; снимите флажок, чтобы включить этап Exploit)",
    "传播 / Worker 输出":"Распространение / Вывод Worker","// 等待创建作业或启动 Worker…":"// Ожидание создания задания или запуска Worker…","Worker 日志尾部":"Хвост журнала Worker","// worker.log 暂无输出":"// в worker.log пока нет вывода",
    "Mode":"Режим","Ports / Protocol":"Порты / протокол","no stats":"нет статистики","下发任务":"Выдать задачу","目标 Agent":"Целевой Agent","任务类型":"Тип задачи",
    "ping — 心跳应答":"ping — ответ heartbeat","telemetry — 系统信息":"telemetry — сведения о системе","noop — 空操作":"noop — пустая операция","local_privesc_check — 只读提权面检查":"local_privesc_check — проверка поверхности повышения привилегий только для чтения","persist_status — 查询持久化状态":"persist_status — запросить состояние закрепления","evasion_check — 反分析环境检查":"evasion_check — проверка среды против анализа","harvest_credentials — 凭据采集（实验）":"harvest_credentials — сбор учётных данных (лаборатория)","custom — 自定义类型…":"custom — произвольный тип…","自定义任务类型":"Произвольный тип задачи",
    "清空":"Очистить","⚡ 下发任务":"⚡ Выдать задачу","C2 响应":"Ответ C2","// 等待下发任务…":"// Ожидание выдачи задачи…","LAB ONLY":"ТОЛЬКО ЛАБОРАТОРИЯ","DDoS / 压测参数":"Параметры DDoS / нагрузки","执行 Agent":"Исполняющий Agent","向量 Vector":"Вектор","HTTP / 应用层":"HTTP / Прикладной уровень","L3/L4 直接洪泛":"Прямые флуды L3/L4","协议专用 UDP":"Протокольные UDP",
    "http — HTTP/1.1 请求洪泛":"http — флуд HTTP/1.1 запросами","slowloris — 慢速头部耗尽":"slowloris — медленное исчерпание заголовков","slowpost — RUDY 慢速 body":"slowpost — медленное тело RUDY","tcp — TCP 数据洪泛":"tcp — флуд TCP-данными","udp — UDP 数据泛洪":"udp — флуд UDP-датаграммами","syn — TCP SYN 洪泛（Linux raw/root）":"syn — SYN-флуд TCP (Linux raw/root)","dnsq — DNS 随机查询洪泛":"dnsq — флуд случайными DNS-запросами","teamspeak — TS3 状态查询":"teamspeak — запрос статуса TS3","vse — Valve A2S_INFO 查询":"vse — запрос Valve A2S_INFO",
    "目标 Targets":"Цели","（非 http：逗号分隔 IP:PORT；http：完整 URL，多个用逗号分隔）":"(кроме http: IP:PORT через запятую; http: полные URL через запятую)","允许范围 Allowed CIDRs":"Разрешённые CIDR","fail-closed：目标不在范围内 Agent 直接拒绝。":"fail-closed: Agent отклоняет цели вне области.","保护 IP Protected IPs（可选）":"Защищённые IP (необязательно)","留空表示不额外保护":"Оставьте пустым без дополнительной защиты","并发 Concurrency（1–256）":"Параллелизм (1–256)","持续秒数 Duration（≤300）":"Длительность, сек (≤300)","最大尝试 Max Requests（≤10,000,000）":"Макс. попыток Max Requests (≤10,000,000)","限速 Rate（次/秒，0=不限）":"Лимит скорости (оп/с, 0=без ограничения)","Payload 大小（udp/tcp/http body/slowpost 分片）":"Размер payload (udp/tcp/http body/фрагмент slowpost)","slowpost 上限 256；协议专用向量填 0 用固定报文。":"slowpost максимум 256; для протокольных векторов 0 = фиксированный пакет.","HTTP Method（仅 http）":"HTTP-метод (только http)","超时 Timeout（ms）":"Тайм-аут (мс)","选项":"Опции","Randomize headers（http）":"Случайные заголовки (http)","⚡ 开始压测":"⚡ Начать нагрузочный тест","压测响应":"Ответ нагрузочного теста","// 等待下发压测任务…":"// Ожидание выдачи нагрузочной задачи…","攻击任务记录（type=attack）":"История атакующих задач (type=attack)","向量":"Вектор","状态":"Статус","耗时":"Длительность",
    "数据已刷新":"Данные обновлены","ONLINE":"В СЕТИ","OFFLINE":"НЕ В СЕТИ","online":"в сети","offline":"не в сети","succeeded":"успешно","failed":"ошибка","completed":"завершено","assigned":"назначено","cancelled":"отменено","pending":"ожидание","running":"выполняется","error":"ошибка","unknown":"неизвестно","ok":"OK"
  };

  const ES = {
    "Operations":"Operaciones","Control":"Control","C2 Operations Center":"Centro de operaciones C2","总览 Overview":"Resumen","受控节点 Agents":"Agentes","任务 Tasks":"Tareas","传播 Propagation":"Propagación","攻击 Attack":"Ataque","任务控制台 Console":"Consola de tareas",
    "LOCAL TIME":"HORA LOCAL","刷新":"Actualizar","C2 ONLINE":"C2 EN LÍNEA","C2 OFFLINE":"C2 DESCONECTADO","CONNECTING":"CONECTANDO",
    "Atomic-Lab 控制中心 · 实时态势":"Centro de control Atomic-Lab · Situación en tiempo real","已注册终端与在线状态":"Equipos registrados y estado en línea","任务账本 · 租约 · 幂等上报":"Registro de tareas · concesiones · informes idempotentes","凭据传播 · 横向移动 · 自动投递":"Propagación de credenciales · Movimiento lateral · Entrega automática","Agent 内置 DDoS / 压力测试向量 · 仅隔离靶场":"Vectores DDoS / estrés integrados en Agent · Solo laboratorio aislado","向受控节点下发操作":"Enviar operaciones a nodos controlados",
    "在线 Agent":"Agentes en línea","任务成功":"Tareas exitosas","传播作业":"Trabajos de propagación","受感染资产":"Activos infectados","在线节点":"Nodos en línea","实时活动":"Actividad en vivo","最近任务":"Tareas recientes","查看全部 →":"Ver todo →","＋ 下发任务":"＋ Enviar tarea","＋ 创建传播作业":"＋ Crear trabajo","＋ Dispatch Task":"＋ Enviar tarea",
    "暂无 Agent 注册":"No hay agentes registrados","暂无任务":"No hay tareas","暂无传播作业":"No hay trabajos de propagación","暂无压测任务":"No hay tareas de estrés","暂无日志":"No hay registros","该筛选条件下没有任务":"No hay tareas para este filtro",
    "Agents":"Agentes","Agent":"Agente","国家/地区":"País / Región","状态":"Estado","版本":"Versión","最后心跳":"Último latido","快捷操作":"Acciones rápidas","任务 ID":"ID de tarea","类型":"Tipo","目标":"Objetivo","创建时间":"Creado","结果摘要":"Resumen del resultado","任务详情":"Detalles de la tarea","尝试":"Intentos","创建":"Creado",
    "任务队列 Tasks":"Cola de tareas","任务队列":"Cola de tareas","全部":"Todas","成功":"Exitosas","进行中":"Activas","失败/取消":"Fallidas/Canceladas",
    "Worker 状态":"Estado del Worker","允许范围 (fail-closed)":"Ámbito permitido (fail-closed)","投递物":"Carga útil","▶ 启动 Worker":"▶ Iniciar Worker","■ 停止":"■ Detener","新建传播作业":"Nuevo trabajo de propagación","作业名称 Name":"Nombre del trabajo","模式 Mode":"Modo","目标 CIDR":"CIDR objetivo","端口 Ports":"Puertos","协议 Protocol":"Protocolo","并发 Concurrency":"Concurrencia",
    "可选 targets（host:port，逗号分隔）":"targets opcionales (host:port, separados por comas)","插件 IDs（exploit/auto）":"IDs de plugins (exploit/auto)","可选 artifact 路径提示":"Ruta artifact opcional (sugerencia)","留空则由 CIDR+端口展开":"Déjelo vacío para expandir desde CIDR + puertos","留空则用 Worker 本地 -artifact；通常无需填写":"Déjelo vacío para usar el -artifact local del Worker; normalmente no es necesario",
    "credential — 凭据登录传播":"credential — Propagación por inicio de sesión con credenciales","exploit — 漏洞插件利用":"exploit — Explotación con plugins de vulnerabilidades","auto — 探测+利用+传播":"auto — Descubrir + explotar + propagar",
    "exploit 模式仅检测（check_only=true，不实际利用；取消勾选才会启用 Exploit 阶段）":"Modo exploit: solo comprobación (check_only=true, sin explotación real; desmarque para habilitar la fase Exploit)",
    "传播 / Worker 输出":"Propagación / Salida del Worker","// 等待创建作业或启动 Worker…":"// Esperando crear un trabajo o iniciar el Worker…","Worker 日志尾部":"Final del registro del Worker","// worker.log 暂无输出":"// worker.log aún sin salida",
    "Mode":"Modo","Ports / Protocol":"Puertos / protocolo","no stats":"sin datos","下发任务":"Enviar tarea","目标 Agent":"Agent objetivo","任务类型":"Tipo de tarea",
    "ping — 心跳应答":"ping — respuesta de latido","telemetry — 系统信息":"telemetry — información del sistema","noop — 空操作":"noop — sin operación","local_privesc_check — 只读提权面检查":"local_privesc_check — comprobación de solo lectura de escalada de privilegios","persist_status — 查询持久化状态":"persist_status — consultar estado de persistencia","evasion_check — 反分析环境检查":"evasion_check — comprobación de entorno anti-análisis","harvest_credentials — 凭据采集（实验）":"harvest_credentials — recolección de credenciales (laboratorio)","custom — 自定义类型…":"custom — tipo personalizado…","自定义任务类型":"Tipo de tarea personalizado",
    "清空":"Limpiar","⚡ 下发任务":"⚡ Enviar tarea","C2 响应":"Respuesta de C2","// 等待下发任务…":"// Esperando enviar una tarea…","LAB ONLY":"SOLO LABORATORIO","DDoS / 压测参数":"Parámetros DDoS / estrés","执行 Agent":"Agent ejecutor","向量 Vector":"Vector","HTTP / 应用层":"HTTP / Capa de aplicación","L3/L4 直接洪泛":"Inundaciones directas L3/L4","协议专用 UDP":"UDP específicos de protocolo",
    "http — HTTP/1.1 请求洪泛":"http — Inundación de peticiones HTTP/1.1","slowloris — 慢速头部耗尽":"slowloris — Agotamiento lento de cabeceras","slowpost — RUDY 慢速 body":"slowpost — Cuerpo lento RUDY","tcp — TCP 数据洪泛":"tcp — Inundación de datos TCP","udp — UDP 数据泛洪":"udp — Inundación de datagramas UDP","syn — TCP SYN 洪泛（Linux raw/root）":"syn — Inundación SYN TCP (Linux raw/root)","dnsq — DNS 随机查询洪泛":"dnsq — Inundación de consultas DNS aleatorias","teamspeak — TS3 状态查询":"teamspeak — Consulta de estado TS3","vse — Valve A2S_INFO 查询":"vse — Consulta Valve A2S_INFO",
    "目标 Targets":"Objetivos","（非 http：逗号分隔 IP:PORT；http：完整 URL，多个用逗号分隔）":"(no http: IP:PORT separados por comas; http: URL completas separadas por comas)","允许范围 Allowed CIDRs":"CIDR permitidos","fail-closed：目标不在范围内 Agent 直接拒绝。":"fail-closed: el Agent rechaza objetivos fuera del ámbito.","保护 IP Protected IPs（可选）":"IP protegidas (opcional)","留空表示不额外保护":"Déjelo vacío para no añadir protección","并发 Concurrency（1–256）":"Concurrencia (1–256)","持续秒数 Duration（≤300）":"Duración en segundos (≤300)","最大尝试 Max Requests（≤10,000,000）":"Máx. intentos Max Requests (≤10,000,000)","限速 Rate（次/秒，0=不限）":"Límite de tasa (op/s, 0=ilimitado)","Payload 大小（udp/tcp/http body/slowpost 分片）":"Tamaño de payload (udp/tcp/http body/fragmento slowpost)","slowpost 上限 256；协议专用向量填 0 用固定报文。":"slowpost máx. 256; use 0 para paquetes fijos de vectores específicos.","HTTP Method（仅 http）":"Método HTTP (solo http)","超时 Timeout（ms）":"Tiempo de espera (ms)","选项":"Opciones","Randomize headers（http）":"Aleatorizar cabeceras (http)","⚡ 开始压测":"⚡ Iniciar prueba de estrés","压测响应":"Respuesta de la prueba","// 等待下发压测任务…":"// Esperando enviar una tarea de estrés…","攻击任务记录（type=attack）":"Historial de tareas de ataque (type=attack)","向量":"Vector","状态":"Estado","耗时":"Duración",
    "数据已刷新":"Datos actualizados","ONLINE":"EN LÍNEA","OFFLINE":"DESCONECTADO","online":"en línea","offline":"desconectado","succeeded":"exitosa","failed":"fallida","completed":"completado","assigned":"asignada","cancelled":"cancelada","pending":"pendiente","running":"ejecutando","error":"error","unknown":"desconocido","ok":"OK"
  };

  const ZH = {
    "Operations":"作战","Control":"控制","C2 Operations Center":"C2 作战中心","LOCAL TIME":"本地时间","CONNECTING":"连接中","C2 ONLINE":"C2 在线","C2 OFFLINE":"C2 离线",
    "operator · 127.0.0.1":"操作员 · 127.0.0.1","● streaming":"● 实时推送","LIVE":"实时",
    "ONLINE":"在线","OFFLINE":"离线","online":"在线","offline":"离线","succeeded":"成功","failed":"失败","completed":"已完成","assigned":"已分配","cancelled":"已取消","pending":"等待中","running":"运行中","error":"错误","unknown":"未知","ok":"正常",
    "Agent":"节点","Agents":"节点","● online":"● 在线","● streaming":"● 实时推送",
    "Mode":"模式","Ports / Protocol":"端口 / 协议","no stats":"无统计","no stats ":"无统计","LAB ONLY":"仅限实验室","Attempts / Sent / Errors":"尝试 / 已发送 / 错误",
    "数据已刷新":"数据已刷新"
  };
  const MAPS = {"zh-CN":ZH, "en":EN, "ja":JA, "ko":KO, "ru":RU, "es":ES};
  /* Supplemental strings for health strip, command palette and attack vector extensions.
     English is the fallback for any non-Chinese locale; main labels are localized in all five locales. */
  const I18N_EXT = {
    en: {
      "攻击 / 压测 Attack":"Attack / Stress","传播作业 Propagation":"Propagation Jobs","健康态势":"System Health","失败任务":"Failed Tasks","等待首次更新…":"Waiting for first update…","最后更新":"Last updated","每 3 秒轮询":"Polling every 3 s","重连中":"Reconnecting",
      "RECONNECTING":"RECONNECTING","DEGRADED":"DEGRADED","UNKNOWN":"UNKNOWN","C2 DEGRADED":"C2 DEGRADED","C2 UNKNOWN":"C2 UNKNOWN",
      "搜索":"Search","命令面板":"Command Palette","命令面板 (Ctrl+K)":"Command Palette (Ctrl+K)","搜索页面、Agent、任务，或输入命令…":"Search pages, Agents, tasks, or run a command…","没有匹配的命令或对象":"No matching commands or objects",
      "页面":"Pages","命令":"Commands","任务":"Tasks","刷新数据":"Refresh data","立即获取最新状态":"Fetch the latest state now","选择":"select","执行":"run","关闭":"close",
      "slowread — SlowRead 慢读连接占用":"slowread — SlowRead connection holding","TLS / 握手":"TLS / Handshake","tls-handshake — TLS 握手 / ClientHello":"tls-handshake — TLS handshake / ClientHello",
      "（http/slowread：完整 URL，逗号分隔；其他：IP:PORT）":"(http/slowread: full URLs, comma-separated; others: IP:PORT)",
      "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size（body 大小）与 CacheBust。":"HTTP/1.1 request flood: use full URLs (e.g. http://127.0.0.1:8080/); supports method / randomize / payload_size (body size) and CacheBust.",
      "TCP 数据洪泛：建立连接后写入随机数据，真实源地址，纯 Go 无需 raw；可开启 TCP Stream 长连接持续发送。":"TCP data flood: writes random data after connecting with a real source address; pure Go, no raw sockets; optionally enable TCP Stream for a persistent connection.",
      "DNS 随机查询洪泛：向目标 UDP 53 发送随机 QNAME 的 A 查询；可附加固定后缀、随机标签数与 EDNS0。":"Random DNS query flood: sends random-QNAME A queries to UDP 53; optional fixed suffix, random label count and EDNS0.",
      "SlowRead：发送 HTTP/1.1 GET 后读取响应头，以极小速率读取或完全不读 body，长期占用连接。目标仅支持 http:// URL。":"SlowRead: sends an HTTP/1.1 GET, reads response headers, then reads the body very slowly or not at all to hold connections open. Supports http:// URLs only.",
      "TLS 握手：对目标 IP:PORT 新建 TLS 连接；full 完成握手，clienthello 仅发送 ClientHello 后关闭。始终校验证书，可配置 SNI、ALPN、追加 CA。":"TLS handshake: opens a new TLS connection to an IP:PORT target; full completes the handshake, clienthello closes after sending only ClientHello. Certificates are always verified; SNI, ALPN and extra CAs are configurable.",
      "CacheBust 模式（http）":"CacheBust mode (http)","off — 关闭":"off — Disabled","query — 查询参数":"query — Query parameter","path — URL 路径":"path — URL path",
      "CacheBust 参数名（仅 query）":"CacheBust parameter name (query only)","CacheBust 随机字节数（4–32）":"CacheBust random bytes (4–32)",
      "query 在 URL 查询参数追加随机值（默认参数名 _cb）；path 在路径后追加随机段并忽略参数名；随机字节留空或 0 时默认 8。":"query appends a random value as a URL query parameter (default name _cb); path appends a random segment after the path and ignores the parameter name; empty or 0 random bytes defaults to 8.",
      "DNS Suffix（可选固定后缀）":"DNS Suffix (optional fixed suffix)","留空保持纯随机 QNAME；填写后随机标签拼在该后缀之前。":"Leave empty for fully random QNAMEs; when set, random labels are prepended to this suffix.",
      "DNS 随机标签数（0–3）":"DNS random labels (0–3)","0 保持旧行为（每次随机 1–3 个标签）。":"0 keeps legacy behavior (1–3 random labels per query).",
      "附加 OPT 伪记录":"Append OPT pseudo-RR","EDNS UDP 大小（512–1232）":"EDNS UDP size (512–1232)","仅勾选 EDNS0 时发送；0 等价默认 1232。":"Sent only when EDNS0 is enabled; 0 is equivalent to the default 1232.",
      "固定后缀与随机标签受 DNS 255 字节名长度和 payload_size 预算约束；未启用任何扩展时 dnsq 行为不变。":"Fixed suffix and random labels are bounded by the 255-byte DNS name limit and payload_size budget; dnsq behavior is unchanged when no extension is enabled.",
      "TCP 模式":"TCP mode","启用 TCP Stream 长连接":"Enable persistent TCP Stream","Stream 间隔 ms（0=默认 200）":"Stream interval ms (0=default 200)","显式值须为 50–60000 ms。":"Explicit values must be 50–60000 ms.",
      "关闭时为一次性 TCP 数据洪泛；开启后每连接持续写块，块大小取 payload_size（0→512，最大 65536 字节）。":"Off = one-shot TCP data flood; on = each connection writes chunks continuously. Chunk size is payload_size (0→512, max 65536 bytes).",
      "每次读取 body 字节（0–256）":"Body bytes per read (0–256)","0 表示读完响应头后完全不读 body。":"0 means no body reads at all after response headers.","读取间隔 ms（0=默认 1000）":"Read interval ms (0=default 1000)","显式值须为 100–60000 ms。":"Explicit values must be 100–60000 ms.",
      "SO_RCVBUF 字节（可选，0=不改）":"SO_RCVBUF bytes (optional, 0=unchanged)","非 0 时须为 1024–4194304；部分平台不支持设置接收缓冲区。":"Non-zero values must be 1024–4194304; some platforms do not support setting the receive buffer.",
      "slowread 仅支持 http:// URL；payload_size 在此向量下不使用。每工作线程最多保持一条连接。":"slowread supports http:// URLs only; payload_size is unused for this vector. Each worker holds at most one connection.",
      "TLS Handshake 模式":"TLS handshake mode","full — 完成完整握手":"full — Complete handshake","clienthello — 仅发送 ClientHello 后关闭":"clienthello — Send ClientHello then close",
      "SNI / 校验名（可选）":"SNI / verification name (optional)","不改变实际拨号的目标 IP。":"Does not change the dialed target IP.","ALPN（可选，逗号分隔）":"ALPN (optional, comma-separated)","最多 8 项，每项 1–255 个可打印 ASCII 字符。":"Up to 8 entries; each 1–255 printable ASCII characters.",
      "CA 文件（可选，PEM）":"CA file (optional, PEM)","Agent 主机上的文件路径；仅追加可信根，不关闭证书校验。":"File path on the Agent host; adds trusted roots only and never disables certificate verification.",
      "目标填 IP:PORT。full 完成 TLS 握手后关闭；clienthello 在首次成功写入 ClientHello 后即中止。TLS 最低版本 1.2，证书校验始终开启。":"Targets are IP:PORT. full completes the TLS handshake then closes; clienthello aborts right after the first successful ClientHello write. Minimum TLS 1.2; certificate verification is always on.",
      "slowread 仅支持 http:// URL":"slowread supports http:// URLs only","CacheBust 随机字节数必须在 4–32":"CacheBust random bytes must be within 4–32","CacheBust 参数名仅允许字母、数字、_ . -，长度 1–32":"CacheBust parameter name allows only letters, digits, _ . - and length 1–32",
      "DNS 随机标签数必须为 0–3 的整数":"DNS random labels must be an integer within 0–3","EDNS UDP 大小必须在 512–1232":"EDNS UDP size must be within 512–1232","TCP Stream 间隔必须为 0 或 50–60000 ms":"TCP Stream interval must be 0 or 50–60000 ms",
      "TLS ALPN 最多填写 8 项":"TLS ALPN accepts at most 8 entries","TLS ALPN 每项须为 1–255 个可打印 ASCII 字符":"Each TLS ALPN entry must be 1–255 printable ASCII characters",
      "SlowRead 每次读取字节必须为 0–256 的整数":"SlowRead bytes per read must be an integer within 0–256","SlowRead 读取间隔必须为 0 或 100–60000 ms":"SlowRead read interval must be 0 or 100–60000 ms","SlowRead SO_RCVBUF 必须为 0 或 1024–4194304":"SlowRead SO_RCVBUF must be 0 or 1024–4194304"
    },
    ja: {
      "攻击 / 压测 Attack":"攻撃 / 負荷試験","传播作业 Propagation":"伝播ジョブ","健康态势":"システム状態","失败任务":"失敗タスク","等待首次更新…":"初回更新を待機中…","最后更新":"最終更新","每 3 秒轮询":"3 秒ごとにポーリング","重连中":"再接続中","RECONNECTING":"再接続中","DEGRADED":"縮退","UNKNOWN":"不明","C2 DEGRADED":"C2 縮退","C2 UNKNOWN":"C2 状態不明",
      "搜索":"検索","命令面板":"コマンドパレット","命令面板 (Ctrl+K)":"コマンドパレット (Ctrl+K)","搜索页面、Agent、任务，或输入命令…":"ページ、Agent、タスクを検索、またはコマンドを入力…","没有匹配的命令或对象":"一致するコマンドまたはオブジェクトはありません","页面":"ページ","命令":"コマンド","任务":"タスク","刷新数据":"データを更新","立即获取最新状态":"最新状態を今すぐ取得","选择":"選択","执行":"実行","关闭":"閉じる",
      "slowread — SlowRead 慢读连接占用":"slowread — SlowRead 低速読み取り接続保持","TLS / 握手":"TLS / ハンドシェイク","tls-handshake — TLS 握手 / ClientHello":"tls-handshake — TLS ハンドシェイク / ClientHello","（http/slowread：完整 URL，逗号分隔；其他：IP:PORT）":"（http/slowread：完全な URL をカンマ区切り、その他：IP:PORT）",
      "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size（body 大小）与 CacheBust。":"HTTP/1.1 リクエストフラッド：完全な URL（例 http://127.0.0.1:8080/）を指定。method / randomize / payload_size（body サイズ）と CacheBust に対応。",
      "TCP 数据洪泛：建立连接后写入随机数据，真实源地址，纯 Go 无需 raw；可开启 TCP Stream 长连接持续发送。":"TCP データフラッド：接続後にランダムデータを書き込み、実送信元アドレスを使用。純 Go で raw socket 不要。TCP Stream を有効にすると長接続で送信を継続。",
      "DNS 随机查询洪泛：向目标 UDP 53 发送随机 QNAME 的 A 查询；可附加固定后缀、随机标签数与 EDNS0。":"DNS ランダムクエリフラッド：対象の UDP 53 にランダム QNAME の A クエリを送信。固定サフィックス、ランダムラベル数、EDNS0 を追加可能。",
      "SlowRead：发送 HTTP/1.1 GET 后读取响应头，以极小速率读取或完全不读 body，长期占用连接。目标仅支持 http:// URL。":"SlowRead：HTTP/1.1 GET 送信後にレスポンスヘッダーを読み、body を非常に低速で読むか全く読まずに接続を保持。対象は http:// URL のみ。",
      "TLS 握手：对目标 IP:PORT 新建 TLS 连接；full 完成握手，clienthello 仅发送 ClientHello 后关闭。始终校验证书，可配置 SNI、ALPN、追加 CA。":"TLS ハンドシェイク：対象 IP:PORT へ新しい TLS 接続を確立。full はハンドシェイク完了、clienthello は ClientHello 送信後に切断。証明書検証は常に有効で、SNI、ALPN、追加 CA を設定可能。",
      "CacheBust 模式（http）":"CacheBust モード（http）","off — 关闭":"off — 無効","query — 查询参数":"query — クエリパラメータ","path — URL 路径":"path — URL パス","CacheBust 参数名（仅 query）":"CacheBust パラメータ名（query のみ）","CacheBust 随机字节数（4–32）":"CacheBust ランダムバイト数（4–32）",
      "DNS Suffix（可选固定后缀）":"DNS サフィックス（任意の固定サフィックス）","DNS 随机标签数（0–3）":"DNS ランダムラベル数（0–3）","附加 OPT 伪记录":"OPT 疑似 RR を追加","EDNS UDP 大小（512–1232）":"EDNS UDP サイズ（512–1232）","TCP 模式":"TCP モード","启用 TCP Stream 长连接":"TCP Stream 長接続を有効化","Stream 间隔 ms（0=默认 200）":"Stream 間隔 ms（0=既定 200）",
      "每次读取 body 字节（0–256）":"1 回の body 読み取りバイト数（0–256）","读取间隔 ms（0=默认 1000）":"読み取り間隔 ms（0=既定 1000）","SO_RCVBUF 字节（可选，0=不改）":"SO_RCVBUF バイト数（任意、0=変更なし）",
      "TLS Handshake 模式":"TLS ハンドシェイクモード","full — 完成完整握手":"full — 完全なハンドシェイク","clienthello — 仅发送 ClientHello 后关闭":"clienthello — ClientHello のみ送信して切断","SNI / 校验名（可选）":"SNI / 検証名（任意）","ALPN（可选，逗号分隔）":"ALPN（任意、カンマ区切り）","CA 文件（可选，PEM）":"CA ファイル（任意、PEM）"
    },
    ko: {
      "攻击 / 压测 Attack":"공격 / 부하 테스트","传播作业 Propagation":"전파 작업","健康态势":"시스템 상태","失败任务":"실패한 작업","等待首次更新…":"첫 업데이트 대기 중…","最后更新":"마지막 업데이트","每 3 秒轮询":"3초마다 폴링","重连中":"재연결 중","RECONNECTING":"재연결 중","DEGRADED":"성능 저하","UNKNOWN":"알 수 없음","C2 DEGRADED":"C2 성능 저하","C2 UNKNOWN":"C2 상태 알 수 없음",
      "搜索":"검색","命令面板":"명령 팔레트","命令面板 (Ctrl+K)":"명령 팔레트 (Ctrl+K)","搜索页面、Agent、任务，或输入命令…":"페이지, Agent, 작업 검색 또는 명령 입력…","没有匹配的命令或对象":"일치하는 명령이나 개체가 없습니다","页面":"페이지","命令":"명령","任务":"작업","刷新数据":"데이터 새로고침","立即获取最新状态":"최신 상태를 지금 가져오기","选择":"선택","执行":"실행","关闭":"닫기",
      "slowread — SlowRead 慢读连接占用":"slowread — SlowRead 저속 읽기 연결 점유","TLS / 握手":"TLS / 핸드셰이크","tls-handshake — TLS 握手 / ClientHello":"tls-handshake — TLS 핸드셰이크 / ClientHello","（http/slowread：完整 URL，逗号分隔；其他：IP:PORT）":"(http/slowread: 전체 URL, 쉼표 구분; 기타: IP:PORT)",
      "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size（body 大小）与 CacheBust。":"HTTP/1.1 요청 플러드: 전체 URL(예: http://127.0.0.1:8080/) 입력. method / randomize / payload_size(body 크기) 및 CacheBust 지원.",
      "TCP 数据洪泛：建立连接后写入随机数据，真实源地址，纯 Go 无需 raw；可开启 TCP Stream 长连接持续发送。":"TCP 데이터 플러드: 연결 후 무작위 데이터를 쓰며 실제 출발지 주소 사용. 순수 Go라 raw socket 불필요. TCP Stream을 켜면 지속 연결로 계속 전송.",
      "DNS 随机查询洪泛：向目标 UDP 53 发送随机 QNAME 的 A 查询；可附加固定后缀、随机标签数与 EDNS0。":"DNS 무작위 쿼리 플러드: 대상 UDP 53에 무작위 QNAME A 쿼리 전송. 고정 접미사, 무작위 라벨 수, EDNS0 선택 가능.",
      "SlowRead：发送 HTTP/1.1 GET 后读取响应头，以极小速率读取或完全不读 body，长期占用连接。目标仅支持 http:// URL。":"SlowRead: HTTP/1.1 GET 전송 후 응답 헤더를 읽고, body를 아주 느리게 읽거나 전혀 읽지 않아 연결을 점유. http:// URL만 지원.",
      "TLS 握手：对目标 IP:PORT 新建 TLS 连接；full 完成握手，clienthello 仅发送 ClientHello 后关闭。始终校验证书，可配置 SNI、ALPN、追加 CA。":"TLS 핸드셰이크: 대상 IP:PORT에 새 TLS 연결을 생성. full은 핸드셰이크 완료, clienthello는 ClientHello만 보내고 종료. 인증서 검증은 항상 켜져 있으며 SNI, ALPN, 추가 CA 설정 가능.",
      "CacheBust 模式（http）":"CacheBust 모드 (http)","off — 关闭":"off — 끄기","query — 查询参数":"query — 쿼리 매개변수","path — URL 路径":"path — URL 경로","CacheBust 参数名（仅 query）":"CacheBust 매개변수 이름 (query 전용)","CacheBust 随机字节数（4–32）":"CacheBust 무작위 바이트 수 (4–32)",
      "DNS Suffix（可选固定后缀）":"DNS Suffix (선택 고정 접미사)","DNS 随机标签数（0–3）":"DNS 무작위 라벨 수 (0–3)","附加 OPT 伪记录":"OPT 의사 레코드 추가","EDNS UDP 大小（512–1232）":"EDNS UDP 크기 (512–1232)","TCP 模式":"TCP 모드","启用 TCP Stream 长连接":"TCP Stream 지속 연결 사용","Stream 间隔 ms（0=默认 200）":"Stream 간격 ms (0=기본 200)",
      "每次读取 body 字节（0–256）":"매 읽기 body 바이트 수 (0–256)","读取间隔 ms（0=默认 1000）":"읽기 간격 ms (0=기본 1000)","SO_RCVBUF 字节（可选，0=不改）":"SO_RCVBUF 바이트 (선택, 0=변경 안 함)",
      "TLS Handshake 模式":"TLS 핸드셰이크 모드","full — 完成完整握手":"full — 전체 핸드셰이크 완료","clienthello — 仅发送 ClientHello 后关闭":"clienthello — ClientHello만 보내고 닫기","SNI / 校验名（可选）":"SNI / 검증 이름 (선택)","ALPN（可选，逗号分隔）":"ALPN (선택, 쉼표 구분)","CA 文件（可选，PEM）":"CA 파일 (선택, PEM)"
    },
    ru: {
      "攻击 / 压测 Attack":"Атака / Нагрузка","传播作业 Propagation":"Задания распространения","健康态势":"Состояние системы","失败任务":"Ошибочные задачи","等待首次更新…":"Ожидание первого обновления…","最后更新":"Последнее обновление","每 3 秒轮询":"Опрос каждые 3 с","重连中":"Переподключение","RECONNECTING":"ПЕРЕПОДКЛЮЧЕНИЕ","DEGRADED":"ДЕГРАДАЦИЯ","UNKNOWN":"НЕИЗВЕСТНО","C2 DEGRADED":"C2 ДЕГРАДАЦИЯ","C2 UNKNOWN":"C2 НЕИЗВЕСТНО",
      "搜索":"Поиск","命令面板":"Командная палитра","命令面板 (Ctrl+K)":"Командная палитра (Ctrl+K)","搜索页面、Agent、任务，或输入命令…":"Поиск страниц, Agent, задач или ввод команды…","没有匹配的命令或对象":"Нет подходящих команд или объектов","页面":"Страницы","命令":"Команды","任务":"Задачи","刷新数据":"Обновить данные","立即获取最新状态":"Получить актуальное состояние сейчас","选择":"выбрать","执行":"выполнить","关闭":"закрыть",
      "slowread — SlowRead 慢读连接占用":"slowread — SlowRead: удержание соединения медленным чтением","TLS / 握手":"TLS / Рукопожатие","tls-handshake — TLS 握手 / ClientHello":"tls-handshake — TLS-рукопожатие / ClientHello","（http/slowread：完整 URL，逗号分隔；其他：IP:PORT）":"(http/slowread: полные URL через запятую; остальные: IP:PORT)",
      "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size（body 大小）与 CacheBust。":"Флуд HTTP/1.1: укажите полные URL (например http://127.0.0.1:8080/); поддерживаются method / randomize / payload_size (размер body) и CacheBust.",
      "TCP 数据洪泛：建立连接后写入随机数据，真实源地址，纯 Go 无需 raw；可开启 TCP Stream 长连接持续发送。":"Флуд TCP-данными: после подключения записывает случайные данные с реальным исходным адресом; чистый Go, raw socket не нужен. TCP Stream включает постоянное соединение и периодическую отправку.",
      "DNS 随机查询洪泛：向目标 UDP 53 发送随机 QNAME 的 A 查询；可附加固定后缀、随机标签数与 EDNS0。":"Флуд случайными DNS-запросами: отправляет A-запросы со случайным QNAME на UDP 53 цели; доступны фиксированный суффикс, число случайных меток и EDNS0.",
      "SlowRead：发送 HTTP/1.1 GET 后读取响应头，以极小速率读取或完全不读 body，长期占用连接。目标仅支持 http:// URL。":"SlowRead: отправляет HTTP/1.1 GET, читает заголовки ответа, затем очень медленно читает body или не читает его вовсе, удерживая соединение. Поддерживаются только URL http://.",
      "TLS 握手：对目标 IP:PORT 新建 TLS 连接；full 完成握手，clienthello 仅发送 ClientHello 后关闭。始终校验证书，可配置 SNI、ALPN、追加 CA。":"TLS-рукопожатие: создаёт новое TLS-соединение к IP:PORT; full завершает рукопожатие, clienthello закрывает соединение после отправки ClientHello. Сертификаты всегда проверяются; можно задать SNI, ALPN и дополнительные CA.",
      "CacheBust 模式（http）":"Режим CacheBust (http)","off — 关闭":"off — Выкл.","query — 查询参数":"query — Параметр запроса","path — URL 路径":"path — Путь URL","CacheBust 参数名（仅 query）":"Имя параметра CacheBust (только query)","CacheBust 随机字节数（4–32）":"Число случайных байт CacheBust (4–32)",
      "DNS Suffix（可选固定后缀）":"DNS Suffix (необязательный фиксированный суффикс)","DNS 随机标签数（0–3）":"Число случайных DNS-меток (0–3)","附加 OPT 伪记录":"Добавить псевдо-RR OPT","EDNS UDP 大小（512–1232）":"Размер EDNS UDP (512–1232)","TCP 模式":"Режим TCP","启用 TCP Stream 长连接":"Включить постоянный TCP Stream","Stream 间隔 ms（0=默认 200）":"Интервал Stream, мс (0=по умолчанию 200)",
      "每次读取 body 字节（0–256）":"Байт body за одно чтение (0–256)","读取间隔 ms（0=默认 1000）":"Интервал чтения, мс (0=по умолчанию 1000)","SO_RCVBUF 字节（可选，0=不改）":"Байты SO_RCVBUF (необязательно, 0=не менять)",
      "TLS Handshake 模式":"Режим TLS Handshake","full — 完成完整握手":"full — Полное рукопожатие","clienthello — 仅发送 ClientHello 后关闭":"clienthello — Отправить ClientHello и закрыть","SNI / 校验名（可选）":"SNI / имя проверки (необязательно)","ALPN（可选，逗号分隔）":"ALPN (необязательно, через запятую)","CA 文件（可选，PEM）":"Файл CA (необязательно, PEM)"
    },
    es: {
      "攻击 / 压测 Attack":"Ataque / Estrés","传播作业 Propagation":"Trabajos de propagación","健康态势":"Estado del sistema","失败任务":"Tareas fallidas","等待首次更新…":"Esperando la primera actualización…","最后更新":"Última actualización","每 3 秒轮询":"Sondeo cada 3 s","重连中":"Reconectando","RECONNECTING":"RECONECTANDO","DEGRADED":"DEGRADADO","UNKNOWN":"DESCONOCIDO","C2 DEGRADED":"C2 DEGRADADO","C2 UNKNOWN":"C2 DESCONOCIDO",
      "搜索":"Buscar","命令面板":"Paleta de comandos","命令面板 (Ctrl+K)":"Paleta de comandos (Ctrl+K)","搜索页面、Agent、任务，或输入命令…":"Busca páginas, Agent, tareas o escribe un comando…","没有匹配的命令或对象":"No hay comandos u objetos coincidentes","页面":"Páginas","命令":"Comandos","任务":"Tareas","刷新数据":"Actualizar datos","立即获取最新状态":"Obtener el estado más reciente ahora","选择":"seleccionar","执行":"ejecutar","关闭":"cerrar",
      "slowread — SlowRead 慢读连接占用":"slowread — SlowRead: retención de conexión con lectura lenta","TLS / 握手":"TLS / Handshake","tls-handshake — TLS 握手 / ClientHello":"tls-handshake — Handshake TLS / ClientHello","（http/slowread：完整 URL，逗号分隔；其他：IP:PORT）":"(http/slowread: URL completas separadas por comas; otros: IP:PORT)",
      "HTTP/1.1 请求洪泛：目标填完整 URL（如 http://127.0.0.1:8080/），支持 method / randomize / payload_size（body 大小）与 CacheBust。":"Inundación HTTP/1.1: use URL completas (p. ej. http://127.0.0.1:8080/); admite method / randomize / payload_size (tamaño del body) y CacheBust.",
      "TCP 数据洪泛：建立连接后写入随机数据，真实源地址，纯 Go 无需 raw；可开启 TCP Stream 长连接持续发送。":"Inundación de datos TCP: tras conectar escribe datos aleatorios con dirección de origen real; Go puro, sin raw sockets. Active TCP Stream para mantener la conexión y enviar por intervalos.",
      "DNS 随机查询洪泛：向目标 UDP 53 发送随机 QNAME 的 A 查询；可附加固定后缀、随机标签数与 EDNS0。":"Inundación de consultas DNS aleatorias: envía consultas A con QNAME aleatorio a UDP 53 del objetivo; admite sufijo fijo, número de etiquetas aleatorias y EDNS0 opcionales.",
      "SlowRead：发送 HTTP/1.1 GET 后读取响应头，以极小速率读取或完全不读 body，长期占用连接。目标仅支持 http:// URL。":"SlowRead: envía un GET HTTP/1.1, lee las cabeceras de respuesta y luego lee el body muy despacio o no lo lee para retener conexiones. Solo admite URL http://.",
      "TLS 握手：对目标 IP:PORT 新建 TLS 连接；full 完成握手，clienthello 仅发送 ClientHello 后关闭。始终校验证书，可配置 SNI、ALPN、追加 CA。":"Handshake TLS: abre una conexión TLS nueva al IP:PORT objetivo; full completa el handshake y clienthello cierra tras enviar solo ClientHello. Los certificados siempre se verifican; SNI, ALPN y CA adicionales son configurables.",
      "CacheBust 模式（http）":"Modo CacheBust (http)","off — 关闭":"off — Desactivado","query — 查询参数":"query — Parámetro de consulta","path — URL 路径":"path — Ruta de URL","CacheBust 参数名（仅 query）":"Nombre del parámetro CacheBust (solo query)","CacheBust 随机字节数（4–32）":"Bytes aleatorios CacheBust (4–32)",
      "DNS Suffix（可选固定后缀）":"DNS Suffix (sufijo fijo opcional)","DNS 随机标签数（0–3）":"Etiquetas DNS aleatorias (0–3)","附加 OPT 伪记录":"Añadir pseudo-RR OPT","EDNS UDP 大小（512–1232）":"Tamaño UDP EDNS (512–1232)","TCP 模式":"Modo TCP","启用 TCP Stream 长连接":"Habilitar TCP Stream persistente","Stream 间隔 ms（0=默认 200）":"Intervalo Stream ms (0=por defecto 200)",
      "每次读取 body 字节（0–256）":"Bytes de body por lectura (0–256)","读取间隔 ms（0=默认 1000）":"Intervalo de lectura ms (0=por defecto 1000)","SO_RCVBUF 字节（可选，0=不改）":"Bytes SO_RCVBUF (opcional, 0=sin cambio)",
      "TLS Handshake 模式":"Modo TLS Handshake","full — 完成完整握手":"full — Handshake completo","clienthello — 仅发送 ClientHello 后关闭":"clienthello — Enviar solo ClientHello y cerrar","SNI / 校验名（可选）":"SNI / nombre de verificación (opcional)","ALPN（可选，逗号分隔）":"ALPN (opcional, separado por comas)","CA 文件（可选，PEM）":"Archivo CA (opcional, PEM)"
    },
    "zh-CN": {
      "UNKNOWN":"未知","DEGRADED":"降级","RECONNECTING":"重连中","C2 DEGRADED":"C2 降级","C2 UNKNOWN":"C2 状态未知"
    }
  };
  Object.keys(I18N_EXT).forEach(lang => { if (MAPS[lang]) Object.assign(MAPS[lang], I18N_EXT[lang]); });
  /* Second-wave attack vectors: HTTP/2 framing, chunked slow POST and raw ACK. English is complete; other locales localize primary labels and fall back to English for long hints/errors. */
  const I18N_EXT_H2 = {
    en: {
      "（URL 向量填完整 http(s):// URL，逗号分隔；其他填 IP:PORT）":"(URL vectors: full http(s):// URLs, comma-separated; others: IP:PORT)",
      "HTTP Method（http / http2）":"HTTP Method (http / http2)","Randomize headers（http / http2）":"Randomize headers (http / http2)",
      "http2 — HTTP/2 请求洪泛":"http2 — HTTP/2 request flood","h2-rapid-reset — HTTP/2 Rapid Reset":"h2-rapid-reset — HTTP/2 Rapid Reset","h2-continuation — HTTP/2 CONTINUATION 帧":"h2-continuation — HTTP/2 CONTINUATION frames","h2-settings — HTTP/2 SETTINGS 帧":"h2-settings — HTTP/2 SETTINGS frames","h2-ping — HTTP/2 PING 帧":"h2-ping — HTTP/2 PING frames","h2-empty-data — HTTP/2 空 DATA 帧":"h2-empty-data — HTTP/2 empty DATA frames","slowpost-chunked — 分块传输慢速 POST":"slowpost-chunked — chunked slow POST","ack — TCP ACK 原始包（IPv4 raw）":"ack — raw TCP ACK (IPv4 raw)",
      "分块慢速 POST：发送 Transfer-Encoding: chunked 的 POST 头并声明超大分块，按 slow_post_interval_ms 滴灌 payload_size 字节（0→1，最大 256）且永不结束分块。目标填 IP:PORT。":"Chunked slow POST: sends a Transfer-Encoding: chunked POST head declaring one oversized chunk, then dribbles payload_size bytes (0→1, max 256) every slow_post_interval_ms without completing that chunk or sending the terminating chunk. Targets are IP:PORT.",
      "HTTP/2 请求洪泛：对 URL 目标使用 h2c-prior（http://）或 tls-alpn（https://）；支持 method / randomize / payload_size（body 大小）。":"HTTP/2 request flood: uses h2c-prior (http://) or tls-alpn (https://) for URL targets; supports method / randomize / payload_size (body size).",
      "HTTP/2 Rapid Reset：快速打开流，发送 HEADERS 后立即以 RST_STREAM(CANCEL) 重置；支持 h2c-prior 或 tls-alpn。":"HTTP/2 Rapid Reset: rapidly opens streams, sends HEADERS then immediately resets with RST_STREAM(CANCEL); supports h2c-prior or tls-alpn.",
      "HTTP/2 CONTINUATION：发送不完整 HEADERS 后持续发送 CONTINUATION 帧；h2_continuation_frames 与 h2_frame_bytes 仅此向量可用。":"HTTP/2 CONTINUATION: sends an incomplete HEADERS frame then a continuous run of CONTINUATION frames; h2_continuation_frames and h2_frame_bytes apply only to this vector.",
      "HTTP/2 SETTINGS：在连接上持续发送空 SETTINGS 帧；支持 h2c-prior 或 tls-alpn，无额外数值字段。":"HTTP/2 SETTINGS: continuously sends empty SETTINGS frames on the connection; supports h2c-prior or tls-alpn; no extra numeric fields.",
      "HTTP/2 PING：持续发送带 8 字节序列载荷的 PING 帧；支持 h2c-prior 或 tls-alpn，无额外数值字段。":"HTTP/2 PING: continuously sends PING frames with an 8-byte sequence payload; supports h2c-prior or tls-alpn; no extra numeric fields.",
      "HTTP/2 Empty DATA：打开流后持续发送零长度 DATA 帧；支持 h2c-prior 或 tls-alpn，无额外数值字段。":"HTTP/2 Empty DATA: opens a stream then continuously sends zero-length DATA frames; supports h2c-prior or tls-alpn; no extra numeric fields.",
      "TCP ACK 原始包：Linux raw IPv4 socket 发送独立 ACK 段（真实源地址，无伪造；随机端口/序列号/确认号），需 root/CAP_NET_RAW；仅 IPv4，无额外字段，忽略 payload_size。":"Raw TCP ACK: sends standalone ACK segments from a Linux raw IPv4 socket with the real source address and no spoofing; random ports/sequence/ack numbers. Requires root/CAP_NET_RAW; IPv4 only, no extra fields, payload_size ignored.",
      "HTTP/2 模式 h2_mode":"HTTP/2 mode h2_mode","h2c-prior — h2c 明文先验（http://）":"h2c-prior — h2c plaintext prior knowledge (http://)","tls-alpn — TLS ALPN h2（https://）":"tls-alpn — TLS ALPN h2 (https://)",
      "h2c-prior 仅匹配 http://；tls-alpn 仅匹配 https:// 且证书始终校验。":"h2c-prior matches http:// only; tls-alpn matches https:// only and always verifies certificates.",
      "CONTINUATION 帧数 h2_continuation_frames（0=默认 16，1–128）":"CONTINUATION frame count h2_continuation_frames (0=default 16, 1–128)","仅 h2-continuation 使用；0 使用默认 16。":"Used only by h2-continuation; 0 selects the default 16.",
      "CONTINUATION 每帧字节 h2_frame_bytes（0=默认 1024，1–16384）":"CONTINUATION bytes per frame h2_frame_bytes (0=default 1024, 1–16384)","仅 h2-continuation 使用；0 使用默认 1024。":"Used only by h2-continuation; 0 selects the default 1024.",
      "固定为 h2（由 HTTP/2 向量强制）":"Fixed to h2 (enforced by the HTTP/2 vectors)",
      "h2_mode 必须与 URL 协议一致；h2c-prior 不发送任何 TLS 选项。h2_continuation_frames × h2_frame_bytes ≤ 65472，且仅 h2-continuation 可用。http2 基线支持 method / randomize / payload_size（body 0–1048576）；帧向量忽略这些字段。":"h2_mode must match the URL scheme; h2c-prior sends no TLS options. h2_continuation_frames × h2_frame_bytes ≤ 65472 and only h2-continuation accepts them. The http2 baseline supports method / randomize / payload_size (body 0–1048576); frame vectors ignore those fields.",
      "分片间隔 slow_post_interval_ms（0=默认 2000，100–60000）":"Chunk interval slow_post_interval_ms (0=default 2000, 100–60000)","显式值须为 100–60000 ms；0 使用默认 2000 ms。":"Explicit values must be 100–60000 ms; 0 uses the default 2000 ms.",
      "发送 Transfer-Encoding: chunked 的 POST 头并声明一个超大分块，随后每 interval 滴灌 payload_size 字节（0→1，最大 256），永不写完分块或终止块。目标填 IP:PORT。":"Sends a Transfer-Encoding: chunked POST head declaring one oversized chunk, then dribbles payload_size bytes (0→1, max 256) every interval without ever completing that chunk or writing the terminating chunk. Targets are IP:PORT.",
      "slowpost-chunked 的 payload_size 必须在 0–256":"slowpost-chunked payload_size must be within 0–256","slow_post_interval_ms 必须为整数毫秒":"slow_post_interval_ms must be an integer number of milliseconds","slow_post_interval_ms 必须为 0 或 100–60000":"slow_post_interval_ms must be 0 or 100–60000",
      "HTTP/2 模式无效":"Invalid HTTP/2 mode","HTTP/2 目标必须为 http:// 或 https:// URL":"HTTP/2 targets must be http:// or https:// URLs","HTTP/2 tls-alpn 仅支持 https:// URL":"HTTP/2 tls-alpn supports https:// URLs only","HTTP/2 h2c-prior 仅支持 http:// URL":"HTTP/2 h2c-prior supports http:// URLs only",
      "http2 的 payload_size 必须在 0–1048576":"http2 payload_size must be within 0–1048576","HTTP/2 CONTINUATION 帧数与每帧字节必须为整数":"HTTP/2 CONTINUATION frame count and frame bytes must be integers","h2_continuation_frames 必须在 1–128":"h2_continuation_frames must be within 1–128","h2_frame_bytes 必须在 1–16384":"h2_frame_bytes must be within 1–16384","HTTP/2 CONTINUATION 头块超过 65472 字节预算":"HTTP/2 CONTINUATION header block exceeds the 65472-byte budget",
      "HTTP/2 SNI 须为 1–253 个可打印 ASCII 字符，不能含空白、斜杠或反斜杠":"HTTP/2 SNI must be 1–253 printable ASCII characters without whitespace, slash or backslash","ack 目标必须为 IPv4:PORT":"ack targets must be IPv4:PORT"
    },
    ja: {
      "（URL 向量填完整 http(s):// URL，逗号分隔；其他填 IP:PORT）":"（URL ベクターは完全な http(s):// URL をカンマ区切り、その他は IP:PORT）","HTTP Method（http / http2）":"HTTP メソッド（http / http2）","Randomize headers（http / http2）":"ヘッダーをランダム化（http / http2）",
      "http2 — HTTP/2 请求洪泛":"http2 — HTTP/2 リクエストフラッド","h2-rapid-reset — HTTP/2 Rapid Reset":"h2-rapid-reset — HTTP/2 Rapid Reset","h2-continuation — HTTP/2 CONTINUATION 帧":"h2-continuation — HTTP/2 CONTINUATION フレーム","h2-settings — HTTP/2 SETTINGS 帧":"h2-settings — HTTP/2 SETTINGS フレーム","h2-ping — HTTP/2 PING 帧":"h2-ping — HTTP/2 PING フレーム","h2-empty-data — HTTP/2 空 DATA 帧":"h2-empty-data — HTTP/2 空 DATA フレーム","slowpost-chunked — 分块传输慢速 POST":"slowpost-chunked — チャンク転送低速 POST","ack — TCP ACK 原始包（IPv4 raw）":"ack — TCP ACK 生パケット（IPv4 raw）",
      "HTTP/2 模式 h2_mode":"HTTP/2 モード h2_mode","h2c-prior — h2c 明文先验（http://）":"h2c-prior — h2c 平文事前知識（http://）","tls-alpn — TLS ALPN h2（https://）":"tls-alpn — TLS ALPN h2（https://）",
      "CONTINUATION 帧数 h2_continuation_frames（0=默认 16，1–128）":"CONTINUATION フレーム数 h2_continuation_frames（0=既定 16、1–128）","CONTINUATION 每帧字节 h2_frame_bytes（0=默认 1024，1–16384）":"CONTINUATION 1 フレームあたりのバイト数 h2_frame_bytes（0=既定 1024、1–16384）","固定为 h2（由 HTTP/2 向量强制）":"h2 に固定（HTTP/2 ベクターにより強制）",
      "分片间隔 slow_post_interval_ms（0=默认 2000，100–60000）":"チャンク間隔 slow_post_interval_ms（0=既定 2000、100–60000）"
    },
    ko: {
      "（URL 向量填完整 http(s):// URL，逗号分隔；其他填 IP:PORT）":"(URL 벡터는 전체 http(s):// URL을 쉼표로 구분, 기타는 IP:PORT)","HTTP Method（http / http2）":"HTTP 메서드 (http / http2)","Randomize headers（http / http2）":"헤더 무작위화 (http / http2)",
      "http2 — HTTP/2 请求洪泛":"http2 — HTTP/2 요청 플러드","h2-rapid-reset — HTTP/2 Rapid Reset":"h2-rapid-reset — HTTP/2 Rapid Reset","h2-continuation — HTTP/2 CONTINUATION 帧":"h2-continuation — HTTP/2 CONTINUATION 프레임","h2-settings — HTTP/2 SETTINGS 帧":"h2-settings — HTTP/2 SETTINGS 프레임","h2-ping — HTTP/2 PING 帧":"h2-ping — HTTP/2 PING 프레임","h2-empty-data — HTTP/2 空 DATA 帧":"h2-empty-data — HTTP/2 빈 DATA 프레임","slowpost-chunked — 分块传输慢速 POST":"slowpost-chunked — 청크 전송 저속 POST","ack — TCP ACK 原始包（IPv4 raw）":"ack — TCP ACK 원시 패킷 (IPv4 raw)",
      "HTTP/2 模式 h2_mode":"HTTP/2 모드 h2_mode","h2c-prior — h2c 明文先验（http://）":"h2c-prior — h2c 평문 사전 지식 (http://)","tls-alpn — TLS ALPN h2（https://）":"tls-alpn — TLS ALPN h2 (https://)",
      "CONTINUATION 帧数 h2_continuation_frames（0=默认 16，1–128）":"CONTINUATION 프레임 수 h2_continuation_frames (0=기본 16, 1–128)","CONTINUATION 每帧字节 h2_frame_bytes（0=默认 1024，1–16384）":"CONTINUATION 프레임당 바이트 h2_frame_bytes (0=기본 1024, 1–16384)","固定为 h2（由 HTTP/2 向量强制）":"h2로 고정 (HTTP/2 벡터가 강제)",
      "分片间隔 slow_post_interval_ms（0=默认 2000，100–60000）":"청크 간격 slow_post_interval_ms (0=기본 2000, 100–60000)"
    },
    ru: {
      "（URL 向量填完整 http(s):// URL，逗号分隔；其他填 IP:PORT）":"(URL-векторы: полные URL http(s):// через запятую; остальные: IP:PORT)","HTTP Method（http / http2）":"HTTP-метод (http / http2)","Randomize headers（http / http2）":"Случайные заголовки (http / http2)",
      "http2 — HTTP/2 请求洪泛":"http2 — флуд HTTP/2-запросами","h2-rapid-reset — HTTP/2 Rapid Reset":"h2-rapid-reset — HTTP/2 Rapid Reset","h2-continuation — HTTP/2 CONTINUATION 帧":"h2-continuation — фреймы HTTP/2 CONTINUATION","h2-settings — HTTP/2 SETTINGS 帧":"h2-settings — фреймы HTTP/2 SETTINGS","h2-ping — HTTP/2 PING 帧":"h2-ping — фреймы HTTP/2 PING","h2-empty-data — HTTP/2 空 DATA 帧":"h2-empty-data — пустые фреймы HTTP/2 DATA","slowpost-chunked — 分块传输慢速 POST":"slowpost-chunked — медленный POST с chunked-кодированием","ack — TCP ACK 原始包（IPv4 raw）":"ack — необработанный TCP ACK (IPv4 raw)",
      "HTTP/2 模式 h2_mode":"Режим HTTP/2 h2_mode","h2c-prior — h2c 明文先验（http://）":"h2c-prior — h2c без TLS, prior knowledge (http://)","tls-alpn — TLS ALPN h2（https://）":"tls-alpn — TLS ALPN h2 (https://)",
      "CONTINUATION 帧数 h2_continuation_frames（0=默认 16，1–128）":"Число фреймов CONTINUATION h2_continuation_frames (0=по умолчанию 16, 1–128)","CONTINUATION 每帧字节 h2_frame_bytes（0=默认 1024，1–16384）":"Байт на фрейм CONTINUATION h2_frame_bytes (0=по умолчанию 1024, 1–16384)","固定为 h2（由 HTTP/2 向量强制）":"Фиксировано h2 (задаётся векторами HTTP/2)",
      "分片间隔 slow_post_interval_ms（0=默认 2000，100–60000）":"Интервал чанков slow_post_interval_ms (0=по умолчанию 2000, 100–60000)"
    },
    es: {
      "（URL 向量填完整 http(s):// URL，逗号分隔；其他填 IP:PORT）":"(Vectores URL: URL completas http(s):// separadas por comas; resto: IP:PORT)","HTTP Method（http / http2）":"Método HTTP (http / http2)","Randomize headers（http / http2）":"Aleatorizar cabeceras (http / http2)",
      "http2 — HTTP/2 请求洪泛":"http2 — Inundación de peticiones HTTP/2","h2-rapid-reset — HTTP/2 Rapid Reset":"h2-rapid-reset — HTTP/2 Rapid Reset","h2-continuation — HTTP/2 CONTINUATION 帧":"h2-continuation — Tramas HTTP/2 CONTINUATION","h2-settings — HTTP/2 SETTINGS 帧":"h2-settings — Tramas HTTP/2 SETTINGS","h2-ping — HTTP/2 PING 帧":"h2-ping — Tramas HTTP/2 PING","h2-empty-data — HTTP/2 空 DATA 帧":"h2-empty-data — Tramas DATA vacías HTTP/2","slowpost-chunked — 分块传输慢速 POST":"slowpost-chunked — POST lento con transferencia chunked","ack — TCP ACK 原始包（IPv4 raw）":"ack — Paquete TCP ACK sin procesar (IPv4 raw)",
      "HTTP/2 模式 h2_mode":"Modo HTTP/2 h2_mode","h2c-prior — h2c 明文先验（http://）":"h2c-prior — h2c en claro con conocimiento previo (http://)","tls-alpn — TLS ALPN h2（https://）":"tls-alpn — TLS ALPN h2 (https://)",
      "CONTINUATION 帧数 h2_continuation_frames（0=默认 16，1–128）":"Número de tramas CONTINUATION h2_continuation_frames (0=por defecto 16, 1–128)","CONTINUATION 每帧字节 h2_frame_bytes（0=默认 1024，1–16384）":"Bytes por trama CONTINUATION h2_frame_bytes (0=por defecto 1024, 1–16384)","固定为 h2（由 HTTP/2 向量强制）":"Fijado a h2 (impuesto por los vectores HTTP/2)",
      "分片间隔 slow_post_interval_ms（0=默认 2000，100–60000）":"Intervalo de chunks slow_post_interval_ms (0=por defecto 2000, 100–60000)"
    }
  };
  Object.keys(I18N_EXT_H2).forEach(lang => { if (MAPS[lang]) Object.assign(MAPS[lang], I18N_EXT_H2[lang]); });
  const DEFAULT = 'zh-CN';
  const params = new URLSearchParams(location.search);
  let saved = params.get('lang') || localStorage.getItem('atomic.lang') || DEFAULT;
  if (!SUPPORTED.includes(saved)) saved = DEFAULT;
  let current = saved;

  function lookup(src) {
    const m = MAPS[current];
    if (m && Object.prototype.hasOwnProperty.call(m, src)) return m[src];
    if (current !== 'zh-CN' && Object.prototype.hasOwnProperty.call(EN, src)) return EN[src];
    return src;
  }

  /* Dynamic strings that contain runtime values. */
  const PAT = {
    'zh-CN': [
      [/^(\d+) online \/ (\d+) total$/, '$1 在线 / 共 $2'],
      [/^online (\d+) \/ (\d+) total$/, '在线 $1 / 共 $2'],
      [/^(\d+) offline$/, '$1 离线'],
      [/^(\d+) failed$/, '$1 失败'],
      [/^succeeded (\d+) · failed (\d+) · cancelled (\d+)$/, '成功 $1 · 失败 $2 · 已取消 $3'],
      [/^findings (\d+)$/, '发现 $1 项'],
      [/^worker: (.+)$/, '工作节点: $1'],
      [/^online assets$/, '在线资产']
    ],
    en: [
      [/^已下发 (.+) → (.+)$/, 'Dispatched $1 → $2'],
      [/^已下发 attack\[(.+)\] → (.+)$/, 'Dispatched attack[$1] → $2'],
      [/^任务详情 · (.+)$/, 'Task Details · $1'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker already running, PID $1'],
      [/^Worker 已启动 PID (.+)$/, 'Worker started, PID $1'],
      [/^Worker 已停止（PID (.+)）$/, 'Worker stopped (PID $1)'],
      [/^Worker 当前未运行$/, 'Worker is not running'],
      [/^传播作业已创建 (.+)$/, 'Propagation job created: $1'],
      [/^刷新失败: (.*)$/, 'Refresh failed: $1'],
      [/^下发失败: (.*)$/, 'Dispatch failed: $1'],
      [/^请求失败: (.*)$/, 'Request failed: $1'],
      [/^压测下发失败: (.*)$/, 'Stress dispatch failed: $1'],
      [/^创建作业失败: (.*)$/, 'Job creation failed: $1'],
      [/^Worker 启动失败$/, 'Failed to start Worker'],
      [/^停止失败$/, 'Failed to stop'],
      [/^任务 (.+) · (.+)$/, 'Task $1 · $2'],
      [/^✓ HTTP (\d+) · (\d+)ms · 已下发，等待 Agent 回报…$/, '✓ HTTP $1 · $2ms · Dispatched, waiting for Agent report…'],
      [/^✓ HTTP (\d+) · (\d+)ms · 作业已入队，等待 Worker 领取$/, '✓ HTTP $1 · $2ms · Job queued, waiting for Worker'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker already running PID $1']
    ],
    ja: [
      [/^已下发 (.+) → (.+)$/, '$1 を送信 → $2'], [/^任务详情 · (.+)$/, 'タスク詳細 · $1'], [/^已下发 attack\[(.+)\] → (.+)$/, '攻撃[$1] を送信 → $2'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker は既に実行中 PID $1'], [/^Worker 已启动 PID (.+)$/, 'Worker を起動しました PID $1'], [/^Worker 已停止（PID (.+)）$/, 'Worker を停止しました（PID $1）'], [/^传播作业已创建 (.+)$/, '伝播ジョブを作成しました $1'],
      [/^刷新失败: (.*)$/, '更新失敗: $1'], [/^压测下发失败: (.*)$/, '負荷試験の送信失敗: $1'], [/^创建作业失败: (.*)$/, 'ジョブ作成失敗: $1']
    ],
    ko: [
      [/^已下发 (.+) → (.+)$/, '$1 전송 → $2'], [/^任务详情 · (.+)$/, '작업 상세 · $1'], [/^已下发 attack\[(.+)\] → (.+)$/, '공격[$1] 전송 → $2'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker가 이미 실행 중 PID $1'], [/^Worker 已启动 PID (.+)$/, 'Worker 시작됨 PID $1'], [/^Worker 已停止（PID (.+)）$/, 'Worker 중지됨 (PID $1)'], [/^传播作业已创建 (.+)$/, '전파 작업 생성됨 $1'],
      [/^刷新失败: (.*)$/, '새로고침 실패: $1'], [/^压测下发失败: (.*)$/, '부하 테스트 전송 실패: $1'], [/^创建作业失败: (.*)$/, '작업 생성 실패: $1']
    ],
    ru: [
      [/^已下发 (.+) → (.+)$/, 'Отправлено $1 → $2'], [/^任务详情 · (.+)$/, 'Детали задачи · $1'], [/^已下发 attack\[(.+)\] → (.+)$/, 'Отправлено attack[$1] → $2'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker уже запущен PID $1'], [/^Worker 已启动 PID (.+)$/, 'Worker запущен PID $1'], [/^Worker 已停止（PID (.+)）$/, 'Worker остановлен (PID $1)'], [/^传播作业已创建 (.+)$/, 'Задание распространения создано: $1'],
      [/^刷新失败: (.*)$/, 'Ошибка обновления: $1'], [/^压测下发失败: (.*)$/, 'Ошибка отправки нагрузочной задачи: $1'], [/^创建作业失败: (.*)$/, 'Ошибка создания задания: $1']
    ],
    es: [
      [/^已下发 (.+) → (.+)$/, '$1 enviado → $2'], [/^任务详情 · (.+)$/, 'Detalles de la tarea · $1'], [/^已下发 attack\[(.+)\] → (.+)$/, 'Ataque[$1] enviado → $2'],
      [/^Worker 已在运行 PID (.+)$/, 'Worker ya en ejecución PID $1'], [/^Worker 已启动 PID (.+)$/, 'Worker iniciado PID $1'], [/^Worker 已停止（PID (.+)）$/, 'Worker detenido (PID $1)'], [/^传播作业已创建 (.+)$/, 'Trabajo de propagación creado: $1'],
      [/^刷新失败: (.*)$/, 'Error al actualizar: $1'], [/^压测下发失败: (.*)$/, 'Error al enviar prueba de estrés: $1'], [/^创建作业失败: (.*)$/, 'Error al crear trabajo: $1']
    ]
  };

  const HTML_KEYS = {
    '#view-propagation > .section-hint': null,
    '#view-propagation .console-grid > .card:first-child .hintline': null,
    '#view-console .callout > div': null,
    '#f-payload + .hint': null,
    '#view-attack > .section-hint': null,
    '#view-attack .callout > div': null
  };
  const HTML_TR = {
    en: {
      '0': 'Propagation jobs leased by Workers over mTLS RPC. credential mode: SSH/Telnet login → upload payload → remote sha256 verify → nohup start → Agent registers online.',
      '1': 'Worker uses -artifact to select the delivery payload. By default it delivers artifacts/agent-bootstrapped-linux-amd64, which already embeds the C2 configuration, so the target needs no extra arguments.',
      '2': 'Dispatched via C2 HTTPS API POST /api/v1/tasks. For isolated lab VMs only. This local panel backend attaches the Bearer token; the token never appears in the browser.',
      '3': 'target_selector is filled with the selected Agent automatically; payload may be an empty object {}. Destructive / post-exploit tasks require the Agent to be started with -enable-post-exploit.',
      '4': 'Calls the Agent built-in internal/stress engine via an attack task. Every vector requires an allowed_cidrs allow-list (fail-closed); targets must be IP literals / URLs inside the allow-list. Isolated labs only.',
      '5': 'Agent must be started with -enable-post-exploit (enabled on vm-persist-1). syn / ack require Linux + root/CAP_NET_RAW (ack is IPv4-only). Only hit lab VMs inside the allow-list; public Internet / real LAN targets are rejected by Scope.'
    },
    ja: {
      '0': 'Worker が mTLS RPC で受け取る伝播ジョブ。credential モード：SSH/Telnet ログイン → ペイロード送信 → リモート sha256 検証 → nohup 起動 → Agent 登録オンライン。',
      '1': 'Worker は -artifact で配信物を指定。既定では C2 設定を内蔵した artifacts/agent-bootstrapped-linux-amd64 を配信するため、ターゲット側に追加引数は不要です。',
      '2': 'C2 HTTPS API POST /api/v1/tasks で送信します。隔離実験 VM 専用です。ローカルパネルのバックエンドが Bearer Token を付与し、ブラウザにはトークンを公開しません。',
      '3': 'target_selector には選択した Agent が自動設定されます。payload は空オブジェクト {} でも可。破壊的・ポストエクスプロイト系タスクは Agent を -enable-post-exploit 付きで起動する必要があります。',
      '4': 'attack タスクで Agent 内蔵の internal/stress エンジンを呼び出します。全ベクターで allowed_cidrs 許可リスト（fail-closed）が必須。ターゲットは許可リスト内の IP リテラル/URL のみ。隔離ラボ専用です。',
      '5': 'Agent は -enable-post-exploit 付きで起動する必要があります（vm-persist-1 では有効）。syn / ack は Linux + root/CAP_NET_RAW が必要（ack は IPv4 専用）。許可リスト内の実験 VM のみ対象。公衆網・実 LAN は Scope が拒否します。'
    },
    ko: {
      '0': 'Worker가 mTLS RPC로 받는 전파 작업입니다. credential 모드: SSH/Telnet 로그인 → 페이로드 업로드 → 원격 sha256 검증 → nohup 시작 → Agent 등록 온라인.',
      '1': 'Worker는 -artifact로 배포물을 지정합니다. 기본값은 C2 설정이 내장된 artifacts/agent-bootstrapped-linux-amd64를 배포하므로 대상에 추가 인자가 필요 없습니다.',
      '2': 'C2 HTTPS API POST /api/v1/tasks로 전송합니다. 격리 실험 VM 전용입니다. 로컬 패널 백엔드가 Bearer Token을 붙이며 토큰은 브라우저에 노출되지 않습니다.',
      '3': 'target_selector에는 선택한 Agent가 자동으로 들어갑니다. payload는 빈 객체 {}여도 됩니다. 파괴적/후속 침투 작업은 Agent를 -enable-post-exploit 옵션으로 시작해야 합니다.',
      '4': 'attack 작업으로 Agent 내장 internal/stress 엔진을 호출합니다. 모든 벡터에 allowed_cidrs 허용 목록(fail-closed)이 필수이며 대상은 목록 내 IP 리터럴/URL이어야 합니다. 격리 실험실 전용입니다.',
      '5': 'Agent는 -enable-post-exploit 옵션으로 시작해야 합니다(vm-persist-1 활성화됨). syn / ack은 Linux + root/CAP_NET_RAW가 필요합니다(ack은 IPv4 전용). 허용 목록 내 실험 VM만 대상으로 하세요. 공용 인터넷/실제 LAN은 Scope가 거부합니다.'
    },
    ru: {
      '0': 'Задания распространения, получаемые Worker через mTLS RPC. Режим credential: вход SSH/Telnet → загрузка payload → удалённая проверка sha256 → запуск nohup → Agent регистрируется онлайн.',
      '1': 'Worker использует -artifact для выбора доставляемого файла. По умолчанию доставляется artifacts/agent-bootstrapped-linux-amd64 со встроенной конфигурацией C2, поэтому цели не нужны дополнительные аргументы.',
      '2': 'Отправка через C2 HTTPS API POST /api/v1/tasks. Только для изолированных лабораторных VM. Локальный backend панели добавляет Bearer Token; токен не попадает в браузер.',
      '3': 'target_selector автоматически заполняется выбранным Agent; payload может быть пустым объектом {}. Для разрушительных / постэксплуатационных задач Agent должен быть запущен с -enable-post-exploit.',
      '4': 'Задача attack вызывает встроенный в Agent движок internal/stress. Для каждого вектора обязателен белый список allowed_cidrs (fail-closed); цели должны быть IP-литералами / URL внутри списка. Только изолированные лаборатории.',
      '5': 'Agent должен быть запущен с -enable-post-exploit (включено на vm-persist-1). syn / ack требуют Linux + root/CAP_NET_RAW (ack только IPv4). Атакуйте только лабораторные VM из белого списка; публичный Интернет / реальный LAN отклоняются Scope.'
    },
    es: {
      '0': 'Trabajos de propagación arrendados por Workers mediante mTLS RPC. Modo credential: inicio SSH/Telnet → subida de payload → verificación remota sha256 → inicio nohup → Agent se registra en línea.',
      '1': 'Worker usa -artifact para elegir la carga útil. Por defecto entrega artifacts/agent-bootstrapped-linux-amd64 con la configuración C2 integrada, así que el objetivo no necesita argumentos extra.',
      '2': 'Se envía mediante C2 HTTPS API POST /api/v1/tasks. Solo para VM de laboratorio aisladas. El backend local del panel añade el Bearer Token; el token nunca aparece en el navegador.',
      '3': 'target_selector se rellena automáticamente con el Agent seleccionado; payload puede ser {}. Las tareas destructivas / post-explotación requieren iniciar el Agent con -enable-post-exploit.',
      '4': 'La tarea attack llama al motor interno/stress integrado en Agent. Todos los vectores exigen la lista allowed_cidrs (fail-closed); los objetivos deben ser IP literales / URL dentro de la lista. Solo laboratorios aislados.',
      '5': 'Agent debe iniciarse con -enable-post-exploit (activo en vm-persist-1). syn / ack requieren Linux + root/CAP_NET_RAW (ack solo IPv4). Ataca solo VM de laboratorio dentro de la lista; Scope rechaza Internet público o LAN real.'
    }
  };
  /* capture original zh HTML once */
  const HTML_NODES = [];
  Object.keys(HTML_KEYS).forEach(sel => { const el = document.querySelector(sel); if (el) HTML_NODES.push({ el, sel: String(HTML_NODES.length), orig: el.innerHTML }); });

  function translateCore(src) {
    if (!src) return src;
    const trim = src.trim(); if (!trim) return src;
    const lead = src.match(/^\s*/)[0], trail = src.match(/\s*$/)[0];
    let out = lookup(trim);
    if (out === trim) {
      const pats = PAT[current]; if (pats) for (const [re, rep] of pats) { if (re.test(trim)) { out = trim.replace(re, rep); break; } }
    }
    return lead + out + trail;
  }

  function translateTextNode(n) {
    if (!n || n.nodeType !== 3) return;
    const p = n.parentElement; if (!p) return;
    const tag = p.tagName; if (tag === 'SCRIPT' || tag === 'STYLE') return;
    if (p.closest && p.closest('[data-i18n-skip]')) return;
    /* JS may update a node's text after its first translation. If the visible value no longer matches the text we last applied, treat the new value as a fresh source string; otherwise keep the original source so switching languages still works. */
    if (n.__i18nSrc === undefined || (n.__i18nApplied !== undefined && n.nodeValue !== n.__i18nApplied)) n.__i18nSrc = n.nodeValue;
    const src = n.__i18nSrc;
    const target = translateCore(src);
    if (n.nodeValue !== target) n.nodeValue = target;
    n.__i18nApplied = n.nodeValue;
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateTextNode(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 9 && root.nodeType !== 11) return;
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let n; while ((n = tw.nextNode())) translateTextNode(n);
    const els = root.querySelectorAll ? root.querySelectorAll('[placeholder],[title]') : [];
    els.forEach(el => {
      if (el.closest && el.closest('[data-i18n-skip]')) return;
      ['placeholder','title'].forEach(attr => {
        const v = el.getAttribute(attr); if (!v) return;
        const key = attr === 'placeholder' ? '__i18nPh' : '__i18nTitle';
        if (el[key] === undefined) el[key] = v;
        const src = el[key];
        if (!src) return;
        const trim = src.trim(); if (!trim) return;
        const out = lookup(trim);
        if (out !== trim) el.setAttribute(attr, out);
        else if (el.getAttribute(attr) !== src && current === 'zh-CN') el.setAttribute(attr, src);
      });
    });
  }

  function applyHtmlNodes() {
    HTML_NODES.forEach((o, i) => {
      if (current === 'zh-CN') { o.el.innerHTML = o.orig; }
      else { const d = HTML_TR[current]; const txt = (d && d[i]) || (HTML_TR.en && HTML_TR.en[i]); if (txt) o.el.textContent = txt; }
    });
  }

  function applyLanguage(lang) {
    if (!SUPPORTED.includes(lang)) lang = DEFAULT;
    current = lang;
    document.documentElement.lang = lang;
    localStorage.setItem('atomic.lang', lang);
    const sel = document.getElementById('lang-select'); if (sel) sel.value = lang;
    applyHtmlNodes();
    walk(document.body);
    if (typeof window.render === 'function' && window.state) { try { window.render(); } catch (e) {} }
    applyHtmlNodes(); walk(document.body);
  }

  /* language selector UI */
  const style = document.createElement('style');
  style.textContent = '.lang-wrap{display:flex;align-items:center;gap:6px;background:var(--panel2);border:1px solid var(--line2);border-radius:8px;padding:0 6px 0 9px;height:34px}.lang-wrap svg{width:15px;height:15px;color:#7dd3fc;flex-shrink:0}.lang-select{background:transparent;border:0;color:#cddcee;font-family:inherit;font-size:12.5px;outline:none;cursor:pointer;height:32px;padding:0 2px}.lang-select option{background:#0f1e32;color:#e8f0fb}';
  document.head.appendChild(style);
  const topRight = document.querySelector('.top-right');
  if (topRight) {
    const wrap = document.createElement('div'); wrap.className = 'lang-wrap'; wrap.setAttribute('data-i18n-skip', '');
    wrap.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M2.5 12h19M12 3c2.8 3.3 2.8 14.7 0 18M12 3c-2.8 3.3-2.8 14.7 0 18"/></svg><select id="lang-select" class="lang-select" aria-label="Language"></select>';
    const sel = wrap.querySelector('select');
    LANGS.forEach(([code, name]) => { const opt = document.createElement('option'); opt.value = code; opt.textContent = name; sel.appendChild(opt); });
    sel.value = current;
    sel.addEventListener('change', () => { applyLanguage(sel.value); if (typeof window.refresh === 'function') setTimeout(() => window.refresh(false), 30); });
    const clock = topRight.querySelector('.clock');
    topRight.insertBefore(wrap, clock || topRight.firstChild);
  }

  /* observe dynamic renders & toasts */
  let moBusy = false;
  const mo = new MutationObserver(muts => {
    if (moBusy) return;
    moBusy = true;
    try {
      for (const m of muts) {
        if (m.type === 'childList') { m.addedNodes.forEach(n => { if (n.nodeType === 1 || n.nodeType === 3 || n.nodeType === 11) walk(n); }); }
        else if (m.type === 'characterData') translateTextNode(m.target);
        else if (m.type === 'attributes') { const el = m.target; if (el && el.getAttribute) walk(el); }
      }
    } finally { moBusy = false; }
  });
  mo.observe(document.body, { childList: true, subtree: true, characterData: true });

  window.AtomicI18n = { applyLanguage, get lang() { return current; }, languages: SUPPORTED, t: lookup };
  applyLanguage(current);
  // initial render may resolve after addon load; observer covers late DOM
})();
