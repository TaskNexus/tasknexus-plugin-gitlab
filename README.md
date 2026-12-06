# TaskNexus GitLab 集成插件（`tasknexus-plugin-gitlab`）

面向 TaskNexus 平台的独立 GitLab 集成插件（`plugin_id: "gitlab"`，要求宿主 `SDK ^2.3.0`）。

## 核心能力

- **项目级 GitLab 实例与 Access Token 配置**：在「插件管理 → GitLab 集成 → 项目配置」（`/plugins/gitlab/config`）按项目维护 GitLab 实例地址与 Fernet 加密存储的 Access Token（支持连通性测试），通过宿主 `PluginGitProvider` 为全站提供可搜索仓库下拉、分支拉取与服务端 Token 自动复用（同源校验防泄漏）。
- **GitLab 仓库参数控件**：注册 `gitlab_project`（下拉选仓库存数字项目 ID）、`gitlab_repository`（下拉选仓库存 URL）与 `gitlab_repositories`（多选仓库存 URL 列表），均支持 `${变量}` 模板输入。
- **项目级 OAuth 配置与个人多项目绑定**：支持单个用户在「个人设置 → 第三方账号」中为不同项目分别绑定不同 GitLab 实例或 OAuth 应用的账号，共用 `/auth/gitlab/callback` 回调路径，支持独立重新授权与解绑。
- **工作流授权校验与环境变量注入**：通过宿主 `thirdPartyAccounts` 扩展点注册 `gitlab` 账号提供方，在任务创建前按工作流所属项目校验配置与绑定状态，并在客户端 Agent 执行阶段自动刷新令牌并注入 `AUTH_GITLAB_*` 环境变量。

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
