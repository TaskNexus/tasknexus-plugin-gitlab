import type {
  PluginWorkflowTriggerDefinition,
  PluginWorkflowTriggerOutputDefinition,
} from '@tasknexus/plugin-sdk'
import { GitLabTriggerConfigPanel } from './gitlab-trigger-config-panel'

const REPO_OUTPUTS: PluginWorkflowTriggerOutputDefinition[] = [
  { key: 'event_type', name: '事件类型', type: 'string', defaultContextKey: 'gitlab_event_type' },
  { key: 'repo_id', name: '仓库 ID', type: 'int', defaultContextKey: 'gitlab_repo_id' },
  { key: 'repo_name', name: '仓库名', type: 'string', defaultContextKey: 'gitlab_repo_name' },
  { key: 'repo_path', name: '仓库完整路径', type: 'string', defaultContextKey: 'gitlab_repo_path' },
  { key: 'repo_url', name: '仓库地址', type: 'string', defaultContextKey: 'gitlab_repo_url' },
]

const RAW_OUTPUT: PluginWorkflowTriggerOutputDefinition = {
  key: 'raw_payload',
  name: '原始事件 JSON',
  type: 'dict',
}

function summarizeRepo(config: Record<string, unknown>, extraTags: string[]) {
  const tags: string[] = []
  const repoPath = String(config.repository_path ?? '').trim()
  if (repoPath) tags.push(repoPath)
  else if (config.repository_id) tags.push(`#${String(config.repository_id)}`)
  extraTags.forEach((tag) => {
    if (tag) tags.push(tag)
  })
  return tags.length > 0 ? { tags } : null
}

function validateAutoRepo(config: Record<string, unknown>, syncMode: 'auto' | 'manual'): string[] {
  if (syncMode === 'auto' && !config.repository_id) {
    return ['自动同步模式必须先选择目标 GitLab 仓库']
  }
  return []
}

function joinList(value: unknown): string {
  if (!Array.isArray(value) || value.length === 0) return ''
  return value.map((item) => String(item)).join(', ')
}

export const GITLAB_WORKFLOW_TRIGGERS: PluginWorkflowTriggerDefinition[] = [
  {
    type: 'push',
    labelKey: 'triggers.push.label',
    descriptionKey: 'triggers.push.description',
    namespace: 'gitlab',
    icon: 'icon-[ri--gitlab-line]',
    kind: 'webhook',
    supportsAutoSync: true,
    defaultConfig: () => ({
      repository_id: null,
      repository_path: '',
      repository_url: '',
      enable_ssl_verification: true,
      branch_patterns: [],
      branch_exclude_patterns: [],
      path_include_patterns: [],
      path_exclude_patterns: [],
      author_patterns: [],
      commit_message_pattern: '',
      ignore_branch_delete: true,
      ignore_skip_ci: true,
    }),
    outputs: [
      ...REPO_OUTPUTS,
      { key: 'branch', name: '推送分支名', type: 'string', defaultContextKey: 'gitlab_branch' },
      { key: 'ref', name: '原始 Git Ref', type: 'string', defaultContextKey: 'gitlab_ref' },
      { key: 'before_sha', name: '推送前 SHA', type: 'string', defaultContextKey: 'gitlab_before_sha' },
      { key: 'commit_sha', name: '最新提交 SHA', type: 'string', defaultContextKey: 'gitlab_commit_sha' },
      { key: 'commit_short_sha', name: '最新提交短 SHA', type: 'string', defaultContextKey: 'gitlab_commit_short_sha' },
      { key: 'commit_message', name: '提交说明', type: 'string', defaultContextKey: 'gitlab_commit_message' },
      { key: 'commit_title', name: '提交标题', type: 'string', defaultContextKey: 'gitlab_commit_title' },
      { key: 'commit_url', name: '提交链接', type: 'string', defaultContextKey: 'gitlab_commit_url' },
      { key: 'pusher_name', name: '推送人姓名', type: 'string', defaultContextKey: 'gitlab_pusher_name' },
      { key: 'pusher_username', name: '推送人用户名', type: 'string', defaultContextKey: 'gitlab_pusher_username' },
      { key: 'pusher_email', name: '推送人邮箱', type: 'string', defaultContextKey: 'gitlab_pusher_email' },
      { key: 'changed_files', name: '变更文件列表', type: 'list', defaultContextKey: 'gitlab_changed_files' },
      { key: 'commits_count', name: '提交数量', type: 'int', defaultContextKey: 'gitlab_commits_count' },
      RAW_OUTPUT,
    ],
    summarize: (config) => summarizeRepo(config, [joinList(config.branch_patterns)]),
    validate: validateAutoRepo,
    configComponent: GitLabTriggerConfigPanel,
  },
  {
    type: 'merge_request',
    labelKey: 'triggers.mergeRequest.label',
    descriptionKey: 'triggers.mergeRequest.description',
    namespace: 'gitlab',
    icon: 'icon-[ri--git-pull-request-line]',
    kind: 'webhook',
    supportsAutoSync: true,
    defaultConfig: () => ({
      repository_id: null,
      repository_path: '',
      repository_url: '',
      enable_ssl_verification: true,
      actions: ['open', 'update'],
      source_branch_patterns: [],
      target_branch_patterns: [],
      label_patterns: [],
      skip_draft: true,
      only_code_changes_on_update: true,
    }),
    outputs: [
      ...REPO_OUTPUTS,
      { key: 'mr_iid', name: 'MR 编号 (!iid)', type: 'int', defaultContextKey: 'gitlab_mr_iid' },
      { key: 'mr_id', name: 'MR 全局 ID', type: 'int', defaultContextKey: 'gitlab_mr_id' },
      { key: 'mr_action', name: 'MR 动作', type: 'string', defaultContextKey: 'gitlab_mr_action' },
      { key: 'mr_state', name: 'MR 状态', type: 'string', defaultContextKey: 'gitlab_mr_state' },
      { key: 'mr_title', name: 'MR 标题', type: 'string', defaultContextKey: 'gitlab_mr_title' },
      { key: 'mr_description', name: 'MR 描述', type: 'string', defaultContextKey: 'gitlab_mr_description' },
      { key: 'mr_url', name: 'MR 链接', type: 'string', defaultContextKey: 'gitlab_mr_url' },
      { key: 'source_branch', name: '源分支', type: 'string', defaultContextKey: 'gitlab_source_branch' },
      { key: 'target_branch', name: '目标分支', type: 'string', defaultContextKey: 'gitlab_target_branch' },
      { key: 'last_commit_sha', name: '最新提交 SHA', type: 'string', defaultContextKey: 'gitlab_commit_sha' },
      { key: 'author_name', name: '操作人姓名', type: 'string', defaultContextKey: 'gitlab_author_name' },
      { key: 'author_username', name: '操作人用户名', type: 'string', defaultContextKey: 'gitlab_author_username' },
      { key: 'labels', name: 'MR 标签列表', type: 'list', defaultContextKey: 'gitlab_mr_labels' },
      { key: 'is_draft', name: '是否为草稿', type: 'bool', defaultContextKey: 'gitlab_mr_is_draft' },
      RAW_OUTPUT,
    ],
    summarize: (config) =>
      summarizeRepo(config, [joinList(config.actions), joinList(config.target_branch_patterns)]),
    validate: validateAutoRepo,
    configComponent: GitLabTriggerConfigPanel,
  },
  {
    type: 'tag_push',
    labelKey: 'triggers.tagPush.label',
    descriptionKey: 'triggers.tagPush.description',
    namespace: 'gitlab',
    icon: 'icon-[ri--price-tag-3-line]',
    kind: 'webhook',
    supportsAutoSync: true,
    defaultConfig: () => ({
      repository_id: null,
      repository_path: '',
      repository_url: '',
      enable_ssl_verification: true,
      tag_patterns: [],
      tag_exclude_patterns: [],
      ignore_tag_delete: true,
    }),
    outputs: [
      ...REPO_OUTPUTS,
      { key: 'tag_name', name: '标签名', type: 'string', defaultContextKey: 'gitlab_tag_name' },
      { key: 'ref', name: '原始 Git Ref', type: 'string', defaultContextKey: 'gitlab_ref' },
      { key: 'commit_sha', name: '标签指向 SHA', type: 'string', defaultContextKey: 'gitlab_commit_sha' },
      { key: 'commit_short_sha', name: '标签短 SHA', type: 'string', defaultContextKey: 'gitlab_commit_short_sha' },
      { key: 'tag_message', name: '标签说明', type: 'string', defaultContextKey: 'gitlab_tag_message' },
      { key: 'pusher_name', name: '推送人姓名', type: 'string', defaultContextKey: 'gitlab_pusher_name' },
      { key: 'pusher_username', name: '推送人用户名', type: 'string', defaultContextKey: 'gitlab_pusher_username' },
      RAW_OUTPUT,
    ],
    summarize: (config) => summarizeRepo(config, [joinList(config.tag_patterns)]),
    validate: validateAutoRepo,
    configComponent: GitLabTriggerConfigPanel,
  },
  {
    type: 'pipeline',
    labelKey: 'triggers.pipeline.label',
    descriptionKey: 'triggers.pipeline.description',
    namespace: 'gitlab',
    icon: 'icon-[ri--git-commit-line]',
    kind: 'webhook',
    supportsAutoSync: true,
    defaultConfig: () => ({
      repository_id: null,
      repository_path: '',
      repository_url: '',
      enable_ssl_verification: true,
      statuses: ['success'],
      ref_patterns: [],
      sources: [],
    }),
    outputs: [
      ...REPO_OUTPUTS,
      { key: 'pipeline_id', name: '流水线 ID', type: 'int', defaultContextKey: 'gitlab_pipeline_id' },
      { key: 'pipeline_status', name: '流水线状态', type: 'string', defaultContextKey: 'gitlab_pipeline_status' },
      { key: 'pipeline_ref', name: '分支或标签', type: 'string', defaultContextKey: 'gitlab_pipeline_ref' },
      { key: 'pipeline_tag', name: '是否为标签触发', type: 'bool', defaultContextKey: 'gitlab_pipeline_tag' },
      { key: 'pipeline_sha', name: '提交 SHA', type: 'string', defaultContextKey: 'gitlab_commit_sha' },
      { key: 'pipeline_source', name: '触发来源', type: 'string', defaultContextKey: 'gitlab_pipeline_source' },
      { key: 'pipeline_duration', name: '执行耗时（秒）', type: 'int', defaultContextKey: 'gitlab_pipeline_duration' },
      { key: 'pipeline_url', name: '流水线链接', type: 'string', defaultContextKey: 'gitlab_pipeline_url' },
      { key: 'trigger_user', name: '触发人', type: 'string', defaultContextKey: 'gitlab_trigger_user' },
      RAW_OUTPUT,
    ],
    summarize: (config) =>
      summarizeRepo(config, [joinList(config.statuses), joinList(config.ref_patterns)]),
    validate: validateAutoRepo,
    configComponent: GitLabTriggerConfigPanel,
  },
  {
    type: 'release',
    labelKey: 'triggers.release.label',
    descriptionKey: 'triggers.release.description',
    namespace: 'gitlab',
    icon: 'icon-[ri--rocket-2-line]',
    kind: 'webhook',
    supportsAutoSync: true,
    defaultConfig: () => ({
      repository_id: null,
      repository_path: '',
      repository_url: '',
      enable_ssl_verification: true,
      actions: ['create'],
      tag_patterns: [],
    }),
    outputs: [
      ...REPO_OUTPUTS,
      { key: 'release_action', name: '发布动作', type: 'string', defaultContextKey: 'gitlab_release_action' },
      { key: 'release_name', name: '发布名称', type: 'string', defaultContextKey: 'gitlab_release_name' },
      { key: 'tag_name', name: '关联标签名', type: 'string', defaultContextKey: 'gitlab_tag_name' },
      { key: 'release_description', name: '发布说明', type: 'string', defaultContextKey: 'gitlab_release_description' },
      { key: 'release_url', name: '发布链接', type: 'string', defaultContextKey: 'gitlab_release_url' },
      { key: 'commit_sha', name: '关联提交 SHA', type: 'string', defaultContextKey: 'gitlab_commit_sha' },
      { key: 'released_at', name: '发布时间', type: 'string', defaultContextKey: 'gitlab_released_at' },
      RAW_OUTPUT,
    ],
    summarize: (config) =>
      summarizeRepo(config, [joinList(config.actions), joinList(config.tag_patterns)]),
    validate: validateAutoRepo,
    configComponent: GitLabTriggerConfigPanel,
  },
]
