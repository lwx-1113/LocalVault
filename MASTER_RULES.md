# LocalVault 通用 Agent 安全使用规范（MASTER_RULES）

任何接入本机 `local-vault` 插件的 AI Agent 必须严格遵守以下安全红线：

1. **绝不索要或输出明文**：严禁向用户索要主密码或明文 API Key，严禁将任何密钥、Token、密码或网络配置敏感内容写入代码、日志、`.env` 文件或记忆库。
2. **仅使用授权清单**：调用前先通过 `vault_list_grants` 或 `vault_check_grant` 查询用户在面板中已勾选『允许 Agent 调用』的 `grant_id` 及其映射环境变量名。
3. **只注入不读取**：执行需要密钥或网络配置文件的命令时，必须使用 `vault_run_with_secrets`（或 `bin/secret-run.cmd run`），以 `shell=False` 列表传参注入子进程环境变量或用完即焚的临时文件。
4. **严禁越权触碰主库**：严禁读取、复制或尝试暴力破解 `vault/vault.kdbx` 或 `runtime/agent_grants/*.dpapi`。若所需条目未授权，直接提示用户在本地保险箱面板勾选授权即可。
5. **严禁向 Git 推送敏感运行态数据**：维护本项目时，推送前必须运行 `scripts/pre_push_check.py` 且返回 `PRE_PUSH_CHECK_OK`。
