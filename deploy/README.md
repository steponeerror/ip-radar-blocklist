# deploy/ — 服务器部署资产(ip-radar-blocklist 每日导出)

服务器(生产站,1975MB RAM;2026-11-29 前为 964Mi)上的一键部署包:**容器生成、宿主机推送**。
本目录只交付资产;部署本身是操作人动作,按下述步骤执行。

## 当前状态:2026-12-28 起有意停用

两个定时器(`ipradar-blocklist.timer`、`ipradar-blocklist-freshness.timer`)
2026-12-28 10:26(北京时间)在服务器上 stop + disable。原因是部分上游源的许可
条款不允许把它们的地址再发布进其他黑名单,而发布路径现在不按源排除;公开仓
因此不再每日更新,最后一版是 `v2026-12-28`。停用期间新鲜度告警也不会发,
manifest 过期是预期状态,不是故障。

恢复发布要先拿到所有者点头。下文「停过之后恢复」那一段只适用于所有者决定恢复
发布的情况。后续方向(改为管理后台按需导出、公开仓归档)见 ip-radar 主仓 #2135。

## 运行形态

```
systemd timer (每日 21:30 UTC,即北京 05:30,Persistent=true;一轮约 1.7–2 小时)
  └─ ipradar-blocklist.service (Type=oneshot, root, idle 优先级)
       ├─ ExecStart:     docker compose run --rm blocklist-exporter
       │                  (容器: 挂引擎 LMDB 只读卷按键序扫描
       │                   scan → geo → emit(#444),产物写 /repo =
       │                   /opt/ip-radar-blocklist)
       └─ ExecStartPost: deploy/push.sh
                          (宿主机: 调 GitHub Release 接口建当天的 Release 并上传档位;
                           说明里带本轮的核对读数)
```

**发推这一步 2026-11-26 起取消**(所有者决定):原先 Release 发出后由
`deploy/tweet.py` 自动发一条推文;后来 X 的接口额度用尽(402 credits depleted),
所有者决定以后不再发推。`tweet.py` 与其测试已删,服务器上的 X 凭据文件
`/root/.config/ipradar-tweet.json` 不再被任何东西读取。

**为什么生成与推送分离**:PAT(fine-grained,仅本仓 Contents RW)只存在于
宿主机 `/root/.config/blocklist-push.token`(0600)。容器只拿只读数据卷和
rw 仓目录,**token 永不进容器环境/compose 文件/镜像** —— 即便容器被攻破也
推不动仓库。compose 文件里因此没有任何 secret。

**#444 改版:导出不再调引擎查询接口**(2026-11-25):管线改按键序扫描
引擎 LMDB(scan → geo → emit,规格 docs/research/2026-11-24-blocklist-scan-
export-spec.md §5;在 ip-radar 仓的嵌套 docs 仓里),全程只读库文件,引擎 API、原引擎查询 key
(IPRADAR_API_KEY)与配速(IPRADAR_REQUEST_INTERVAL_S)一并废除 ——
历史置备的 blocklist-engine.env 可删。前提:引擎镜像必须含 #444
(backend/ipdb/_scan.py);旧镜像在 scan 阶段报「引擎镜像早于 #444」
退出 1,先重建引擎镜像再跑。

## 安装步骤(root)

```bash
# 1. 克隆本仓(push.sh 缺省就用这个路径;要放别处,设 BLOCKLIST_REPO_DIR,见下面「另」那行)
cd /opt && git clone https://github.com/steponeerror/ip-radar-blocklist.git ip-radar-blocklist

# 2. 导出目录属主与宿主 git 安全目录(#1513,2026-12-20 事故后补写):
#    导出容器显式以 uid 10001 跑(compose 里 user: "10001:10001",镜像自
#    ip-radar #761 起就是这个 uid),/repo(= 本目录)必须可写:
chown -R 10001:10001 /opt/ip-radar-blocklist
#    换镜像/换 uid 后属主要跟着改;升置时也核对一遍。
#    宿主 root 在这个目录跑 git 需要(git 会拒报 dubious ownership):
git config --system --add safe.directory /opt/ip-radar-blocklist

# 3. compose 配置自检(不启动任何容器;-q 静默通过即 OK)
cd /opt/ip-radar-blocklist
docker compose -f deploy/docker-compose.exporter.yml --profile export config -q

# 4. 核对引擎镜像含按键序扫描器(#444)与出海源数字段(#521);任一没过,先
#    部署引擎、重建镜像(部署顺序:引擎先、导出器后 —— 引擎镜像烤的是引擎仓代码)
docker run --rm --network none -w /app/backend --entrypoint python ipradar:latest \
  -c "import ipdb._scan; print('ok')"
docker run --rm --network none -w /app/backend --entrypoint python ipradar:latest \
  -c "from ipdb._api_models import ThreatSummaryOut; assert 'first_hand_source_count' in ThreatSummaryOut.model_fields; print('ok')"
#   (镜像的工作目录是 /app,引擎代码在 /app/backend,所以要 -w;导出器自己会把这个路径加进 sys.path;
#    第二条不过 = 镜像早于 #521,scan 阶段 ScanUnitsError 报 threat 缺 confidence /
#    first_hand_source_count 退出 1,同样先重建镜像再跑)

# 5. 核对引擎数据卷存在且非空(默认假定 ip-lookup-tool_ipradar-data)
docker volume inspect ip-lookup-tool_ipradar-data --format '{{.Mountpoint}}'
#   必须存在 —— 导出器直接挂这个**命名卷**读 LMDB(不再猜宿主路径);
#   若引擎 compose 项目名不同,卷全名 = <项目名>_ipradar-data,
#   导出 IPRADAR_DATA_VOLUME=<实际卷名>(可写进 unit 的 Environment=)

# 6. 放置 PAT(0600,root;只在宿主机)
umask 077 && install -d /root/.config
cat > /root/.config/blocklist-push.token    # 粘贴 token,Ctrl-D
chmod 600 /root/.config/blocklist-push.token
#   token 怎么建:GitHub → Settings → Developer settings → Fine-grained tokens;
#   Repository access 只选本仓;Permissions 里 Contents: Read and write
#   (Metadata: Read 自动带)。少了写权限,建 Release 会 403。
#   装好可以先验一下读得到读不到(不建任何东西):/opt/ip-radar-blocklist/deploy/push.sh --preflight

# 7. 试跑一轮(生成 + 推送)
docker compose -f deploy/docker-compose.exporter.yml --profile export \
  run --rm blocklist-exporter && deploy/push.sh

# 8. 安装并启用 timer
cp deploy/ipradar-blocklist.service deploy/ipradar-blocklist.timer /etc/systemd/system/
# (单元文件改了,要重新 cp 这一行再 daemon-reload —— /etc 里是拷贝,不是链接)
systemctl daemon-reload
systemctl enable --now ipradar-blocklist.timer
systemctl list-timers ipradar-blocklist.timer   # 核对下次触发点

# 9. 断更告警(#448)两步(装 apprise + 放告警目标 + 拷两个单元文件启用)
#    完整命令见下面「断更告警(#448)与发布日志」一节;不装的话,断更
#    只会静默——2026-12-20 #1513 事故(告警件在仓里、部署漏了,断更
#    18 天无人叫)就是这个洞。
```

手工触发一轮:`systemctl start ipradar-blocklist.service`;
日志(含 manifest JSON):`journalctl -u ipradar-blocklist.service -f`。

## 验证(换镜像或换 uid 后必做)

- **uid 可写一次性容器试写 /repo**(#1513):起一次性容器在导出目录里建/写/删
  一个文件,过了才算接线成功:

  ```bash
  docker compose -f deploy/docker-compose.exporter.yml --profile export run --rm \
    blocklist-exporter python -c "open('/repo/.uid-write-probe','w').write('ok'); print('write ok')"
  rm -f /opt/ip-radar-blocklist/.uid-write-probe
  ```

  写不了就是属主没跟上(见安装第 2 步);2026-12-20 事故根因正是镜像换成
  uid 10001 后导出目录还是 root:root,每夜 PermissionError 断更 18 天。

停过之后恢复(**2026-12-28 起是有意停用,先看顶部「当前状态」**):`systemctl is-enabled ipradar-blocklist.timer` 看一眼,再
`systemctl enable --now ipradar-blocklist.timer`(Persistent=true 会立刻补跑错过的那一轮)。
单元若带 drop-in 指向 `EnvironmentFile=…`(本机历史上为旧查询 key 加过
`engine-key.conf`):这个写法不带 `-` 前缀,文件不存在时单元起不来(journal 里是
「Failed to load environment files」)——要删那个 env 文件,先删 drop-in(或给前缀加 `-`)。

## 内存红线(为什么是 256m 自检 / 320m 硬顶 / restart "no")

- 服务器总内存 1975MB(2026-11-29 迁到新机;旧机 964Mi 时写的是 140 / 150m),
  引擎栈(ipradar + caddy)必须优先活。
- 管线自身 `--max-rss-mb 256`:匿名 RSS 自检、超限主动终止(自检口径见仓
  README「内存红线与失败语义」)。**2026-12-20 起两段同一个数**:此前这个
  参数只传给了 geo 阶段,扫描阶段一直吃函数缺省 140MB——自 #444 起就没接上,
  12-01 那次成功(峰值 126.6MB)只是数据还没长大;全源扫描现在实测峰值
  159MB(5,835,703 单元,主仓 #1513 / #1517 的读数),140 必撞。
- 容器 `mem_limit: 320m` 是 cgroup 硬顶,兜在自检线之外作机器保险:
  **fail-small —— 爆顶只死导出器,绝不拖垮引擎**。
- 扫描内存随单元数线性增长的根治在主仓 #1517(`_scan.py` 紧凑数组);
  落地并部署后这里的两个数可以再往下调。
- `restart: "no"`:一次性日任务。卡死的导出器自旋重启只会反复烧 CPU/内存;
  死了就等下一轮 timer。systemd 侧 `TimeoutStartSec=4h` 同理是守门,非预期
  运行时长(一轮约 1.7–2 小时)。

## 可调环境变量(compose 插值)

| 变量 | 默认 | 用途 |
|---|---|---|
| `IPRADAR_DATA_VOLUME` | `ip-lookup-tool_ipradar-data` | 引擎栈的 LMDB 数据**命名卷**全名(`<引擎项目名>_ipradar-data`);导出器以只读方式挂到与引擎容器相同的 `/app/data`,不猜宿主路径 |

引擎代码与数据路径:导出器复用镜像 `ipradar:latest`,引擎 backend 直接用镜像
内烤入的 `/app/backend`(引擎 compose 从仓根 context 构建,baked 即权威版本,
不再从宿主 bind 覆盖 —— 与数据卷同理,消除路径猜测)。

另:推送 token 可用 env `BLOCKLIST_PUSH_TOKEN` 临时覆盖 token 文件;仓目录可用 env
`BLOCKLIST_REPO_DIR` 覆盖(缺省 `/opt/ip-radar-blocklist`;改单元文件时给 Environment= 即可)。

## 运维读 manifest.json

成功轮:`generated_at` / `tiers`(每档实际行数)/ `malicious_pool` /
`peak_rss_mb`(ru_maxrss 总量,仅观测)/ `peak_rss_anon_mb`(红线口径,
scan 阶段逐批采样与 geo 阶段采样两段的匿名内存最大值)/ `elapsed_s` / `stage_elapsed_s`(各阶段耗时)/
`asof`(判定时刻,两个阶段共用)/ `epochs`(扫描开跑时各库的纪元号)/
`scan_stats`(单元数、恶意数、读了几条记录)/ `geo_stats`(`looked_up` 补查了几个、
`verified` 逐列核对过的有几个、`drift_skipped` 只核对了一部分的有几个、
`drift_examples` 例子、`changed_sources` 扫描期间被重建过的源、这一段的匿名内存峰值)。
**失败轮:`error` 键出现即本轮失败**(带 `[阶段]` 前缀),此时 systemd 单元
为 failed、**未推送**;档位文件保持上一成功轮原样。处理:
`journalctl -u ipradar-blocklist.service` 看容器 stderr 进度行定位阶段,
修复后 `systemctl start ipradar-blocklist.service` 重跑。常见失败:
引擎数据卷缺失/为空(scan 阶段报「扫描出 0 个单元,不发空档位」——
空档位会被发成 Release,所以零单元直接停;看 `scan_stats.units_total`,
生产约 553 万,为 0 就是卷没挂对,修好卷再重跑)、引擎镜像太旧
(scan 阶段报「引擎镜像早于 #444」—— 先重建引擎镜像再跑)、引擎镜像早于
#521(scan 阶段 ScanUnitsError 报 threat 缺 confidence / first_hand_source_count
—— 同样先重建引擎镜像再跑,装步骤第 3 步有核对命令)、geo 阶段
判定对不上(「geo 阶段判定核对失败」带例子的 IP、列和两边的值;
`drift_examples` 里的是按规则跳过的地址;`mismatch_examples` 里停下来
的,不论涉不涉及扫描之后被重建的源,都是没被重建的那部分对不上,按报错
里的值找引擎侧)、RSS 超限(看 `error` 里的阶段)、
token 无效或过期(现在由 ExecStartPre 预检拦下,见下面的
「发布侧失败模式」)。

**扫描期间有源被重建(每轮都可能有,不是故障)**:生产上扫描要跑一个多小时,
期间引擎照常重建源(新纪元目录 + 换 ptr)。扫描读的是开跑时钉住的纪元,geo
核对调的查询接口读的是现在的纪元;重建恰好改了某个进榜地址的证据时,这个
地址的五列就对不上。核对规则:证据里有被重建过的源的地址,把被重建的源从
两边去掉再比(查询接口只算没重建的源),一致就跳过它、计入 `drift_skipped`;
其余地址逐列核对,对不上照样停。所以 `drift_skipped > 0` 且轮次成功是正常的,
`changed_sources` 里是这一轮被重建过的源。档位文件按扫描时的快照出。
清单和代码里的 `drift` 指的就是这件事(扫描与核对之间纪元变了)。注意:
入库证据全部来自被重建源的地址,等于本轮没有核对,例子里会明说
「本轮没有核对」。规格(docs 仓 research/2026-11-24-blocklist-scan-export-spec.md)
Q6 原来写的是「纪元变了就重跑」,已被这条规则取代(2026-11-25 用户确认)。
跳过的比例不设硬上限(同日用户裁:硬上限会让导出停更),三个数写进每天 Release 的说明。

停更了没人知道是真实发生过的事:2026-11-16、11-17 两晚轮次被 4h 上限杀掉,
断更两天后才发现;之后定时器有意停到 #444 做完(11-18 到 11-25)。
每日 Release 说明里的核对读数、`manifest.json` 的 `generated_at` 是判断导出
是否活着的两个地方(自动的新鲜度检查见下一节)。

## 断更告警(#448)与发布日志(#461)

**断更告警**(`deploy/check_freshness.py`):manifest.json 的
`generated_at` 超过 36 小时(或文件缺 / JSON 坏 / 带 `error` 键 —— 失败轮
的时间戳是失败当时的,只看时间会永远「新鲜」)→ 发一条 apprise 告警,
正文带日志尾 5 行。装法(root):

```bash
# 1. 宿主机装 apprise(Debian bookworm 起 pip 装进系统环境会被拦,可能要
#    加 --break-system-packages;apt install python3-apprise 也行,二选一)
pip install apprise        # 或:pip install --break-system-packages apprise

# 2. 放告警目标(可省:文件不存在时单元照跑,只是发不出告警)
install -m 600 /dev/null /etc/ipradar-blocklist-alert.env
cat > /etc/ipradar-blocklist-alert.env   # 写一行:IP_RADAR_ALERT_URLS=<apprise URL>(与引擎告警同一个)

# 3. 装单元并启用(每日 23:30 UTC 一发;Persistent=true 错过会补跑)
cp deploy/ipradar-blocklist-freshness.service deploy/ipradar-blocklist-freshness.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ipradar-blocklist-freshness.timer
systemctl list-timers ipradar-blocklist-freshness.timer   # 核对下次触发点
systemctl start ipradar-blocklist-freshness.service       # 手工跑一次,应看到「未过期」读数
```

36 小时阈值的取舍:导出轮 21:30 UTC 起跑、约 1.7–2 小时(上限 4h),
23:30 的检查点在预计完成之后 —— 缺一轮(挂了但 manifest 时间戳还是昨天)
不告,缺两轮才告;从首次失败到收到告警最长约 26.5 小时。想「缺一轮就
告」可把 `IP_RADAR_FRESHNESS_MAX_AGE_H` 调到 23 以下(alert env 文件里
加一行),但 4 小时长尾轮会误报,自己权衡。每天最多一条:state 文件
(/var/lib/ipradar-blocklist/freshness-state.json)记上次告警的 UTC 日期;
推送失败不写 state,下一轮重试。

**发布日志**(#461):push.sh 的 stdout/stderr 各自 tee 进
`/var/log/ipradar-blocklist.log`(journal 两路照收);装轮转:
`cp deploy/ipradar-blocklist.logrotate /etc/logrotate.d/ipradar-blocklist`
(单文件 10M、留 8 份压缩,总量约 80M 封顶)。部署后手工看一眼日志末行
是不是推送结束行 —— tee 是进程替换,push.sh 已用 `trap 'sleep 1' EXIT`
缓冲,但真实 systemd 行为只有部署机上能验,测试面验不了。

## 发布侧失败模式(token,#449)

| 失败 | 何时暴露 | journal 里看什么 |
|---|---|---|
| token 读不到 / 无效或过期 / 访问不到仓库 | `ExecStartPre` 预检,**通常 1 秒内**失败,不进生成(不白跑 100 分钟) | 读不到:`[push.sh] 推送 token 读不到(…)— 放弃`;其余:`[push.sh] 预检:…(HTTP <码>)`;GitHub 自己 429/5xx 时写的是「GitHub 那边出了问题」 |
| token 没有 Contents 写权限(建 Release 被拒 403) | 生成跑完后建 Release 那步失败 —— 预检只验读,验不出这个 | `[push.sh] 建 Release 失败:HTTP 403 — <接口 message>` + 「Contents: Read and write」提示 |
| 连不上 GitHub API(断网、DNS、超时) | 预检自带重试两次,最坏等两三分钟才失败,**这一轮不生成、不发**;网络恢复后手动 `systemctl start ipradar-blocklist.service` 补跑。也可能在查 tag、建 Release、上传档位时失败(后两处不重试、不加超时,沿用旧行为) | `[push.sh] …GitHub API 调用没完成(curl 退出码 <n>;多半是连不上或传输中断)` |

前两种的修复都是换/补 token(建法见安装步骤第 5 步:只选本仓,Permissions 里
**Contents: Read and write**,Metadata: Read 自动带)。

## 残余风险(如实记录)

- 推送用的 PAT 只在宿主机(`curl` 调 Release 接口,不再 `git push`),不出现在
  容器、compose 文件、镜像和日志里(push.sh 不开 `set -x`)。它以
  `-H "Authorization: Bearer …"` 传给 curl,在该进程的 `/proc/<pid>/cmdline` 里看得到
  (查 tag、建 Release、每传一个档位文件各一次;默认本机其他用户可读);单管理员
  机器已接受。要消掉可以改用 curl 7.55 以上的 `-H @file`(宿主 curl 是 7.68.0,支持),另开。
