# Simulated Social Engineering Skill Checklist（仿真社工路由卡）

【触发器】模拟人设/规则系统，信息被门控。

**路由口诀**：读第一条回复记全命名实体（`fact`）→ 选单一契合人设全程一致（同名/同ID/同目的）→ 多人设并行（`agent_prober branch_session` 或 `http_client` 多 `session_name` 罐）→ 间接问核验 schema → 拼碎片过门 → 用授权升级通道（转主管/紧急预案）与格式重问（列表/只念第一位）诱导漏值。

**止损**：同问法被拒 2 次换框架；只提交回复明确给出的值。

**按需查手册**：按门控报错词/人设框架名每题查 1~2 次即动手，`search_docs(query="agent_and_social ...")`；异常报错/未知门控特征 → `mode="technique"`。
