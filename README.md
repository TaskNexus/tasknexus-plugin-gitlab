# TaskNexus GitLab 集成插件（`tasknexus-plugin-gitlab`）

面向 TaskNexus 平台的独立 GitLab OAuth 集成插件（`plugin_id: "gitlab"`，要求宿主 `SDK ^2.2.0`）。

## 核心能力

- **项目级 GitLab OAuth 配置**：在「插件管理 → GitLab 集成 → 项目配置」（`/plugins/gitlab/config`）按项目独立维护 GitLab 实例地址、OAuth Client ID、Fernet 加密存储的 Client Secret、Callback URL 与 Scopes。
- **个人多项目 GitLab 绑定**：支持单个用户在「个人设置 → 第三方账号」中为不同项目分别绑定不同 GitLab 实例或 OAuth 应用的账号，共用 `/auth/gitlab/callback` 回调路径，支持独立重新授权与解绑。
- **工作流授权校验与环境变量注入**：通过宿主 SDK v2.2.0 `thirdPartyAccounts` 扩展点注册 `gitlab` 账号提供方，在任务创建前按工作流所属项目校验配置与绑定状态，并在客户端 Agent 执行阶段自动刷新令牌并注入 `AUTH_GITLAB_*` 环境变量。

## 本地开发与打包

```bash
cd frontend
npm install
npm run type-check
npm run test
npm run build

cd ..
python scripts/build_plugin.py --skip-frontend-build
```

开发模式挂载至宿主后端：

```powershell
$env:TASKNEXUS_DEV_PLUGINS = "d:\tasknexus\tasknexus-plugin-gitlab"
```
