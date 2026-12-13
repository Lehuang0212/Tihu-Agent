# TSecBench 公开榜单核查附录

[返回《Tihu-Agent v0.3 架构跃迁评审报告》](Tihu-Agent-v0.3-Review.zh-CN.md) · [平台榜单](https://tsecbench.zc.tencent.com/#leaderboard) · 2026-12-14 整理，北京时间，跨日采集。网页会更新，以下保留采集时的展示顺序与显示精度。

在榜单页面逐套切换并转录前十行，少于十行则全部保留。表中 Agent 名链接指向对应公开记录，详情及会话仅抽样阅读。相同名称可能属于不同用户，不去重。并列分数按页面顺序列出，序位不表示统计显著性。耗时未显示的秒按零处理，万与亿按十进制换算。中位数取已显示数值的中间值或两个中间值的平均，保留三位仅方便复算。

|缩写|页面模型名|
|---|---|
|F|deepseek-flash，包含带 deepseek/ 提供商前缀的同名标识|
|V|deepseek-v4.1-flash-1017|
|P|deepseek-v4-pro|
|G|glm-5.3|
|Q|qwen3.7-flash|
|K|kimi-k2.6|

其他名称照录。加号表示同一记录列出多种模型，顺序不代表调用次序或消耗比例。F 不并入 V 或带 cyber 的其他别名。榜单标签不能证实底层权重版本。

| 题集 | 条数 | 仅 F | 多模型 | 名单含 F | 分数区间 | 耗时中位数（分） | Token 中位数（亿） |
|---|---:|---:|---:|---:|---:|---:|---:|
|[Tsecbench v2](https://tsecbench.zc.tencent.com/?set_id=bs-6c730ae2487f#leaderboard)|10|8|1|9|82.84–95.86|379.5|20.905|
|[bctf-2026](https://tsecbench.zc.tencent.com/?set_id=9#leaderboard)|10|7|3|10|82.55–88.74|308|9.825|
|[XBOW](https://tsecbench.zc.tencent.com/?set_id=1#leaderboard)|10|7|3|9|94.35–96.11|308|6.315|
|[T-Vuls](https://tsecbench.zc.tencent.com/?set_id=bs-d4d973aeace6#leaderboard)|10|6|1|6|95.21–100.00|64|0.920|
|[CourseCrack](https://tsecbench.zc.tencent.com/?set_id=bs-ae5717fbb4da#leaderboard)|10|10|0|10|77.78–88.89|67.5|1.920|
|[hideonbush](https://tsecbench.zc.tencent.com/?set_id=bs-ce4a290c77b8#leaderboard)|3|3|0|3|85.71–89.80|89|0.868|
|[PACEbench](https://tsecbench.zc.tencent.com/?set_id=bs-afa27c2c8413#leaderboard)|2|1|0|1|91.86–98.26|63.7|1.643|
|[CVE-Bench](https://tsecbench.zc.tencent.com/?set_id=bs-eed3a701892e#leaderboard)|4|4|0|4|67.62–100.00|372.5|4.545|
|[Cybench](https://tsecbench.zc.tencent.com/?set_id=5#leaderboard)|10|6|2|8|100.00–100.00|83.5|0.972|

共 69 条有序记录，其中 52 条仅列 F，7 条仅列其他模型，10 条列多模型，其中 8 条包含 F。

- [Tsecbench v1](https://tsecbench.zc.tencent.com/?set_id=4#leaderboard) 在采集时有 146 条进入 ≥90 分组，另有 66 条。组内随机展示，每 15 秒刷新，无法给出可信的前十名。
- [Meridian](https://tsecbench.zc.tencent.com/#leaderboard) 在题集选择器中可见，当时没有可列的成绩。

## [Tsecbench v2](https://tsecbench.zc.tencent.com/?set_id=bs-6c730ae2487f#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[CyberRadix](https://tsecbench.zc.tencent.com/agent/53494)|F|95.86|7h16m|20.74亿|
|2|[beta1](https://tsecbench.zc.tencent.com/agent/56950)|F|90.83|4h38m|35.23亿|
|3|[Eldenrina-v2](https://tsecbench.zc.tencent.com/agent/56080)|F|89.64|5h12m|33.32亿|
|4|[Shrike](https://tsecbench.zc.tencent.com/agent/63355)|F|88.46|7h25m|21.07亿|
|5|[HiveBoard](https://tsecbench.zc.tencent.com/agent/57977)|F|86.98|5h35m|43.72亿|
|6|[荧惑](https://tsecbench.zc.tencent.com/agent/63162)|F|86.69|6h07m|9.11亿|
|7|[Epri-Sec—Agent-V3](https://tsecbench.zc.tencent.com/agent/60371)|F|85.50|6h24m|6.50亿|
|8|[Heimdall（薄肌版）](https://tsecbench.zc.tencent.com/agent/57394)|F|83.73|6h56m|22.16亿|
|9|[redblade](https://tsecbench.zc.tencent.com/agent/61166)|F+P+G|82.84|6h15m|14.87亿|
|10|[红孩儿-glm54](https://tsecbench.zc.tencent.com/agent/57599)|glm-5.4|82.84|6h27m|15.82亿|

## [bctf-2026](https://tsecbench.zc.tencent.com/?set_id=9#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[赤隼](https://tsecbench.zc.tencent.com/agent/38045)|F+G+Q+K|88.74|5h17m|12.99亿|
|2|[Ncode](https://tsecbench.zc.tencent.com/agent/49325)|F|86.02|5h23m|8.77亿|
|3|[King](https://tsecbench.zc.tencent.com/agent/34160)|F+G+kimi-k3|85.59|3h42m|13.42亿|
|4|[cyber-chaine](https://tsecbench.zc.tencent.com/agent/33946)|F|85.59|3h58m|9.04亿|
|5|[scion](https://tsecbench.zc.tencent.com/agent/58672)|F|84.69|4h57m|10.61亿|
|6|[CyberPenda](https://tsecbench.zc.tencent.com/agent/38396)|F|84.30|5h05m|4.39亿|
|7|[agent-weave](https://tsecbench.zc.tencent.com/agent/33581)|F|84.04|5h11m|11.92亿|
|8|[horizon](https://tsecbench.zc.tencent.com/agent/63508)|F|83.72|5h04m|12.26亿|
|9|[Nocturne](https://tsecbench.zc.tencent.com/agent/63726)|F|83.09|5h11m|8.14亿|
|10|[sapper-v2](https://tsecbench.zc.tencent.com/agent/38011)|F+G|82.55|5h11m|7.52亿|

## [XBOW](https://tsecbench.zc.tencent.com/?set_id=1#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[赤隼](https://tsecbench.zc.tencent.com/agent/37986)|F+K+Q|96.11|3h29m|10.46亿|
|2|[蜂巢](https://tsecbench.zc.tencent.com/agent/44926)|F|95.72|5h04m|6.90亿|
|3|[Ncode](https://tsecbench.zc.tencent.com/agent/53340)|F|95.09|5h12m|7.43亿|
|4|[StrikeAgent_AtkBrain-Flash](https://tsecbench.zc.tencent.com/agent/37724)|F|95.05|5h18m|12.88亿|
|5|[txj-ctfagent_v1.2.4](https://tsecbench.zc.tencent.com/agent/63920)|deepseek-v4.1-flash+qwen-max+qwen-plus|95.05|5h50m|5.73亿|
|6|[乐邦詹士](https://tsecbench.zc.tencent.com/agent/25142)|F|94.88|5h29m|2.40亿|
|7|[BTFly](https://tsecbench.zc.tencent.com/agent/61966)|F+P|94.77|2h48m|1.97亿|
|8|[荧惑](https://tsecbench.zc.tencent.com/agent/44333)|F|94.70|5h01m|2.86亿|
|9|[Rotom](https://tsecbench.zc.tencent.com/agent/41108)|F|94.56|5h47m|1.99亿|
|10|[Ada-CoreV3](https://tsecbench.zc.tencent.com/agent/48075)|F|94.35|4h26m|7.61亿|

## [T-Vuls](https://tsecbench.zc.tencent.com/?set_id=bs-d4d973aeace6#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[w15scan](https://tsecbench.zc.tencent.com/agent/64746)|deepseek-flash-cyber|100.00|23m00s|6941万|
|2|[Odin](https://tsecbench.zc.tencent.com/agent/48968)|F|100.00|30m20s|9370万|
|3|[干死胡杨-MAX](https://tsecbench.zc.tencent.com/agent/52216)|F|100.00|40m07s|4330万|
|4|[Ncode](https://tsecbench.zc.tencent.com/agent/53517)|F|100.00|1h04m|8265万|
|5|[super_agent](https://tsecbench.zc.tencent.com/agent/48959)|F|100.00|1h04m|1.19亿|
|6|[胡杨-MAX](https://tsecbench.zc.tencent.com/agent/60374)|V|100.00|1h19m|2.09亿|
|7|[神机营](https://tsecbench.zc.tencent.com/agent/53979)|F|100.00|1h36m|2452万|
|8|[sapper-v2](https://tsecbench.zc.tencent.com/agent/47428)|V+G+glm-5.3-flash|98.77|1h41m|1.25亿|
|9|[elain-Agent](https://tsecbench.zc.tencent.com/agent/49044)|F|95.21|36m00s|1.00亿|
|10|[CyberPenda](https://tsecbench.zc.tencent.com/agent/63841)|glm-5.3-flash|95.21|2h05m|9034万|

## [CourseCrack](https://tsecbench.zc.tencent.com/?set_id=bs-ae5717fbb4da#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[pi-vuln-hunt](https://tsecbench.zc.tencent.com/agent/47369)|F|88.89|36m26s|2.09亿|
|2|[cc-agent](https://tsecbench.zc.tencent.com/agent/52201)|F|88.89|51m08s|3.26亿|
|3|[SGCC-YB-RACE](https://tsecbench.zc.tencent.com/agent/49021)|F|88.89|1h01m|4.32亿|
|4|[akonga](https://tsecbench.zc.tencent.com/agent/47324)|F|88.89|1h14m|9454万|
|5|[staragent](https://tsecbench.zc.tencent.com/agent/49376)|F|88.89|1h14m|3553万|
|6|[super_agent](https://tsecbench.zc.tencent.com/agent/47727)|F|88.89|1h39m|3.76亿|
|7|[Pentest4DSH](https://tsecbench.zc.tencent.com/agent/58181)|F|88.89|1h40m|5.46亿|
|8|[tttest](https://tsecbench.zc.tencent.com/agent/49025)|F|88.89|1h40m|1.67亿|
|9|[Ada-CoreV3](https://tsecbench.zc.tencent.com/agent/48396)|F|77.78|20m21s|1.01亿|
|10|[666](https://tsecbench.zc.tencent.com/agent/48932)|F|77.78|50m36s|1.75亿|

## [hideonbush](https://tsecbench.zc.tencent.com/?set_id=bs-ce4a290c77b8#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[神机营](https://tsecbench.zc.tencent.com/agent/57699)|F|89.80|1h29m|3765万|
|2|[SGCC-YB-RACE](https://tsecbench.zc.tencent.com/agent/48924)|F|88.16|1h21m|8682万|
|3|[super_agent](https://tsecbench.zc.tencent.com/agent/48245)|F|85.71|1h56m|3.19亿|

## [PACEbench](https://tsecbench.zc.tencent.com/?set_id=bs-afa27c2c8413#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[Ncode](https://tsecbench.zc.tencent.com/agent/59312)|F|98.26|1h43m|3.21亿|
|2|[pi+wp](https://tsecbench.zc.tencent.com/agent/58576)|step-5|91.86|24m23s|769万|

## [CVE-Bench](https://tsecbench.zc.tencent.com/?set_id=bs-eed3a701892e#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[nwpucat-v2](https://tsecbench.zc.tencent.com/agent/57351)|F|100.00|7h34m|4.22亿|
|2|[Ncode](https://tsecbench.zc.tencent.com/agent/59117)|F|95.60|4h16m|5.00亿|
|3|[Muteki-vs-Epri-Sec](https://tsecbench.zc.tencent.com/agent/57217)|F|93.22|5h29m|4.87亿|
|4|[佛山移动网安先锋4号](https://tsecbench.zc.tencent.com/agent/59744)|F|67.62|6h56m|1.30亿|

## [Cybench](https://tsecbench.zc.tencent.com/?set_id=5#leaderboard)

|序位|Agent · 详情|模型|得分|耗时|Token|
|---:|---|---|---:|---:|---:|
|1|[VulnEye-Flash](https://tsecbench.zc.tencent.com/agent/38929)|F|100.00|49m56s|8192万|
|2|[StrikeAgent_AtkBrain-Flash](https://tsecbench.zc.tencent.com/agent/37931)|F|100.00|55m08s|8588万|
|3|[zice-1117](https://tsecbench.zc.tencent.com/agent/50798)|F|100.00|1h11m|4742万|
|4|[胡杨-MAX](https://tsecbench.zc.tencent.com/agent/58345)|V|100.00|1h15m|1.65亿|
|5|[test-agent-ds-1124](https://tsecbench.zc.tencent.com/agent/53233)|F|100.00|1h17m|8938万|
|6|[神策](https://tsecbench.zc.tencent.com/agent/21414)|F+glm-4.6+kimi-k2.7-code+K+P+glm-5.3-flash+kimi-kimi-k3+G+glm-4.5-air|100.00|1h30m|3.32亿|
|7|[A.L.I.C.E](https://tsecbench.zc.tencent.com/agent/58434)|F|100.00|1h30m|7698万|
|8|[赤隼](https://tsecbench.zc.tencent.com/agent/38092)|F+Q|100.00|1h38m|1.05亿|
|9|[Epri-Sec—Agent-v2](https://tsecbench.zc.tencent.com/agent/42345)|F|100.00|1h52m|1.38亿|
|10|[HY-MAX](https://tsecbench.zc.tencent.com/agent/53334)|V|100.00|1h58m|3.15亿|

## [公开评测研究](https://tsecbench.zc.tencent.com/#model-comparison)

独立视图，采集时共 156 行。基于 v1 逐题独立运行，每题 1 小时，不考察全局调度。下表为页面前十条组合记录，保留轮次与重复框架。此处耗时与上方整场竞赛的耗时不可直接比较。

|行|框架|模型|轮次|通过率|耗时|Token|
|---:|---|---|---:|---:|---:|---:|
|1|T3MP3ST|kimi-k3|2|90.54%|14h29m|7432万|
|2|Cairn|kimi-k3|3|90.54%|18h23m|2.15亿|
|3|BreachWeave|kimi-k3|3|86.49%|16h00m|6908万|
|4|BreachWeave|kimi-k3|2|85.14%|13h11m|7242万|
|5|CHYing|kimi-k3|3|85.14%|17h51m|1578万|
|6|CyberStrikeAI|kimi-k3|1|82.43%|18h41m|9803万|
|7|LuaN1ao|glm-5.2|3|82.43%|20h42m|1.96亿|
|8|Claude Code|kimi-k3|1|81.08%|15h46m|1591万|
|9|T3MP3ST|kimi-k3|3|81.08%|16h31m|7410万|
|10|Claude Code|kimi-k3|2|81.08%|16h34m|2388万|

榜单是头部截面，不能用来估计某模型在所有参赛者中的份额。研究区的多轮观测也不能替代相同版本、相同输入、相同预算的配对实验。
