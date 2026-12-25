import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import {
  Alert,
  Badge,
  buildPluginConfigPath,
  Button,
  Checkbox,
  Field,
  Input,
  MultiSelect,
  PanelSection,
  SearchableSelect,
  useProjectGitRepositories,
  type PluginWorkflowTriggerConfigPanelProps,
  type ProjectGitRepository,
} from '@tasknexus/plugin-sdk'

const MR_ACTION_OPTIONS = [
  { value: 'open', label: '创建 (open)' },
  { value: 'update', label: '更新 (update)' },
  { value: 'merge', label: '合并 (merge)' },
  { value: 'close', label: '关闭 (close)' },
  { value: 'reopen', label: '重新打开 (reopen)' },
  { value: 'approved', label: '审批通过 (approved)' },
  { value: 'unapproved', label: '撤销审批 (unapproved)' },
]

const PIPELINE_STATUS_OPTIONS = [
  { value: 'success', label: '成功 (success)' },
  { value: 'failed', label: '失败 (failed)' },
  { value: 'canceled', label: '已取消 (canceled)' },
  { value: 'running', label: '运行中 (running)' },
  { value: 'pending', label: '等待中 (pending)' },
  { value: 'manual', label: '人工卡点 (manual)' },
  { value: 'skipped', label: '已跳过 (skipped)' },
]

const PIPELINE_SOURCE_OPTIONS = [
  { value: 'push', label: 'push' },
  { value: 'merge_request_event', label: 'merge_request_event' },
  { value: 'web', label: 'web' },
  { value: 'schedule', label: 'schedule' },
  { value: 'trigger', label: 'trigger' },
  { value: 'api', label: 'api' },
]

const RELEASE_ACTION_OPTIONS = [
  { value: 'create', label: '创建发布 (create)' },
  { value: 'update', label: '更新发布 (update)' },
  { value: 'delete', label: '删除发布 (delete)' },
]

function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.map((item) => String(item ?? '').trim()).filter(Boolean)
}

function PatternTagInput({
  value,
  placeholder,
  disabled,
  onChange,
}: {
  value: string[]
  placeholder: string
  disabled: boolean
  onChange: (next: string[]) => void
}) {
  const [draft, setDraft] = useState('')

  const commitDraft = () => {
    const pieces = draft
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
    if (pieces.length === 0) return
    const merged = [...value]
    pieces.forEach((piece) => {
      if (!merged.includes(piece)) merged.push(piece)
    })
    onChange(merged)
    setDraft('')
  }

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault()
      commitDraft()
    } else if (event.key === 'Backspace' && !draft && value.length > 0) {
      onChange(value.slice(0, -1))
    }
  }

  return (
    <div className="flex flex-col gap-1.5">
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {value.map((pattern) => (
            <Badge key={pattern} tone="accent" className="inline-flex items-center gap-1">
              <span>{pattern}</span>
              {!disabled && (
                <button
                  type="button"
                  aria-label={`移除 ${pattern}`}
                  className="inline-flex cursor-pointer items-center text-text-tertiary hover:text-text-destructive"
                  onClick={() => onChange(value.filter((item) => item !== pattern))}
                >
                  <span className="icon-[ri--close-line] size-3" />
                </button>
              )}
            </Badge>
          ))}
        </div>
      )}
      <div className="flex items-center gap-1.5">
        <Input
          size="small"
          disabled={disabled}
          value={draft}
          placeholder={placeholder}
          className="min-w-0 grow"
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={handleKeyDown}
          onBlur={commitDraft}
        />
        {!disabled && draft.trim() && (
          <Button size="small" variant="secondary" onClick={commitDraft}>
            添加
          </Button>
        )}
      </div>
    </div>
  )
}

function useDebouncedSearch(keyword: string, delay = 250) {
  const [debounced, setDebounced] = useState(keyword)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(keyword), delay)
    return () => window.clearTimeout(timer)
  }, [keyword, delay])
  return debounced
}

export function GitLabTriggerConfigPanel({
  projectId,
  triggerType,
  config,
  syncMode,
  readOnly,
  onConfigChange,
}: PluginWorkflowTriggerConfigPanelProps) {
  const { t } = useTranslation('gitlab')
  const [keyword, setKeyword] = useState('')
  const debouncedKeyword = useDebouncedSearch(keyword)
  const repoQuery = useProjectGitRepositories(projectId, debouncedKeyword)
  const cacheRef = useRef<Map<string, ProjectGitRepository>>(new Map())

  const repositories = repoQuery.data?.repositories ?? []
  repositories.forEach((repo) => {
    cacheRef.current.set(String(repo.id), repo)
  })
  const configured = repoQuery.data?.configured === true

  const repositoryId =
    config.repository_id !== undefined && config.repository_id !== null && String(config.repository_id).trim() !== ''
      ? String(config.repository_id)
      : ''
  const repositoryPath = String(config.repository_path ?? '')

  const repoOptions = useMemo(() => {
    const mapped = repositories.map((repo) => ({
      value: String(repo.id),
      label: repo.full_path,
      description: `#${repo.id} · ${repo.repo_url}`,
      icon: 'icon-[ri--gitlab-line]',
    }))
    if (repositoryId && !mapped.some((item) => item.value === repositoryId)) {
      const cached = cacheRef.current.get(repositoryId)
      mapped.unshift({
        value: repositoryId,
        label: cached?.full_path || repositoryPath || `#${repositoryId}`,
        description: cached ? `#${cached.id} · ${cached.repo_url}` : `#${repositoryId}`,
        icon: 'icon-[ri--gitlab-line]',
      })
    }
    return mapped
  }, [repositories, repositoryId, repositoryPath])

  const patch = (updates: Record<string, unknown>) => {
    onConfigChange({ ...config, ...updates })
  }

  const handleSelectRepository = (selectedId: string | null) => {
    if (!selectedId) {
      patch({ repository_id: null, repository_path: '', repository_url: '' })
      return
    }
    const repo = cacheRef.current.get(selectedId)
    const numericId = Number(selectedId)
    patch({
      repository_id: Number.isFinite(numericId) ? numericId : selectedId,
      repository_path: repo?.full_path ?? repositoryPath,
      repository_url: repo?.repo_url ?? String(config.repository_url ?? ''),
    })
  }

  const configPath = projectId
    ? buildPluginConfigPath('gitlab', { scope: 'project', section: 'oauth', projectId })
    : ''

  return (
    <div className="flex flex-col gap-3">
      <PanelSection
        title={t('triggers.repositorySection')}
        tooltip={t('triggers.repositoryTooltip')}
      >
        <div className="flex flex-col gap-2.5">
          {!configured && !repoQuery.isFetching && (
            <Alert tone="warning">
              <span>{t('triggers.unconfiguredToken')}</span>
              {configPath && (
                <Link to={configPath} className="ml-1.5 text-text-accent hover:underline">
                  {t('paramControl.goToConfig')}
                </Link>
              )}
            </Alert>
          )}

          {configured && (
            <Field label={syncMode === 'auto' ? '目标 GitLab 仓库（必填）' : '目标 GitLab 仓库（可选）'}>
              <div className="flex items-center gap-1.5">
                <div className="min-w-0 flex-1">
                  <SearchableSelect
                    value={repositoryId || null}
                    options={repoOptions}
                    loading={repoQuery.isFetching}
                    disabled={readOnly}
                    clearable
                    placeholder={t('paramControl.selectRepo')}
                    searchPlaceholder={t('paramControl.searchRepo')}
                    emptyText={t('paramControl.emptyRepos')}
                    onSearchChange={setKeyword}
                    onChange={handleSelectRepository}
                  />
                </div>
                <Button
                  size="medium"
                  variant="secondary"
                  disabled={readOnly || repoQuery.isFetching}
                  onClick={() => void repoQuery.refetch()}
                >
                  {t('paramControl.refresh')}
                </Button>
              </div>
            </Field>
          )}

          {syncMode === 'manual' && (
            <Field
              label="仓库路径过滤（可选，支持通配符）"
              hint="群组 Webhook 场景可填写如 group/* 限制仅特定仓库触发；留空不限制。"
            >
              <Input
                size="small"
                disabled={readOnly}
                value={repositoryPath}
                placeholder="例如 core/game-client 或 core/*"
                onChange={(event) => patch({ repository_path: event.target.value })}
              />
            </Field>
          )}

          {syncMode === 'auto' && (
            <Checkbox
              checked={config.enable_ssl_verification !== false}
              disabled={readOnly}
              label="启用 Webhook SSL 证书校验"
              onChange={(checked) => patch({ enable_ssl_verification: checked })}
            />
          )}
        </div>
      </PanelSection>

      {triggerType === 'gitlab.push' && (
        <PanelSection title="Push 过滤条件">
          <div className="flex flex-col gap-3">
            <Field label="分支白名单（支持通配符）" hint="留空则匹配所有分支，例如 main、release/*">
              <PatternTagInput
                value={asStringList(config.branch_patterns)}
                placeholder="输入分支规则按回车添加，如 main, release/*"
                disabled={readOnly}
                onChange={(branch_patterns) => patch({ branch_patterns })}
              />
            </Field>
            <Field label="排除分支（可选）">
              <PatternTagInput
                value={asStringList(config.branch_exclude_patterns)}
                placeholder="输入需排除的分支规则，如 wip/*"
                disabled={readOnly}
                onChange={(branch_exclude_patterns) => patch({ branch_exclude_patterns })}
              />
            </Field>
            <Field label="变更文件路径包含（可选）" hint="仅当提交包含命中路径的变更文件时触发">
              <PatternTagInput
                value={asStringList(config.path_include_patterns)}
                placeholder="例如 src/**, Assets/Scripts/**"
                disabled={readOnly}
                onChange={(path_include_patterns) => patch({ path_include_patterns })}
              />
            </Field>
            <Field label="忽略文件路径（可选）" hint="仅当全部变更文件均命中忽略规则时跳过">
              <PatternTagInput
                value={asStringList(config.path_exclude_patterns)}
                placeholder="例如 docs/**, *.md"
                disabled={readOnly}
                onChange={(path_exclude_patterns) => patch({ path_exclude_patterns })}
              />
            </Field>
            <Field label="推送者过滤（可选）">
              <PatternTagInput
                value={asStringList(config.author_patterns)}
                placeholder="用户名或邮箱通配符，如 alice, *@example.com"
                disabled={readOnly}
                onChange={(author_patterns) => patch({ author_patterns })}
              />
            </Field>
            <Field label="提交说明正则（可选）">
              <Input
                size="small"
                disabled={readOnly}
                value={String(config.commit_message_pattern ?? '')}
                placeholder="例如 ^(feat|fix): 或 #release"
                onChange={(event) => patch({ commit_message_pattern: event.target.value })}
              />
            </Field>
            <div className="flex flex-col gap-2">
              <Checkbox
                checked={config.ignore_branch_delete !== false}
                disabled={readOnly}
                label="忽略删除分支事件"
                onChange={(checked) => patch({ ignore_branch_delete: checked })}
              />
              <Checkbox
                checked={config.ignore_skip_ci !== false}
                disabled={readOnly}
                label="跳过包含 [skip ci] / [ci skip] 的提交"
                onChange={(checked) => patch({ ignore_skip_ci: checked })}
              />
            </div>
          </div>
        </PanelSection>
      )}

      {triggerType === 'gitlab.merge_request' && (
        <PanelSection title="Merge Request 过滤条件">
          <div className="flex flex-col gap-3">
            <Field label="触发动作">
              <MultiSelect
                value={asStringList(config.actions).length > 0 ? asStringList(config.actions) : ['open', 'update']}
                options={MR_ACTION_OPTIONS}
                disabled={readOnly}
                placeholder="选择监听的 MR 动作"
                onChange={(actions) => patch({ actions })}
              />
            </Field>
            <Field label="源分支过滤（可选）">
              <PatternTagInput
                value={asStringList(config.source_branch_patterns)}
                placeholder="例如 feat/*, hotfix/*"
                disabled={readOnly}
                onChange={(source_branch_patterns) => patch({ source_branch_patterns })}
              />
            </Field>
            <Field label="目标分支过滤（可选）">
              <PatternTagInput
                value={asStringList(config.target_branch_patterns)}
                placeholder="例如 main, release/*"
                disabled={readOnly}
                onChange={(target_branch_patterns) => patch({ target_branch_patterns })}
              />
            </Field>
            <Field label="标签过滤（可选）" hint="MR 包含任意一个指定标签时触发">
              <PatternTagInput
                value={asStringList(config.label_patterns)}
                placeholder="例如 ready-for-qa, release"
                disabled={readOnly}
                onChange={(label_patterns) => patch({ label_patterns })}
              />
            </Field>
            <div className="flex flex-col gap-2">
              <Checkbox
                checked={config.skip_draft !== false}
                disabled={readOnly}
                label="跳过 Draft / WIP 合并请求"
                onChange={(checked) => patch({ skip_draft: checked })}
              />
              <Checkbox
                checked={config.only_code_changes_on_update !== false}
                disabled={readOnly}
                label="update 动作仅在包含新提交（代码变更）时触发"
                onChange={(checked) => patch({ only_code_changes_on_update: checked })}
              />
            </div>
          </div>
        </PanelSection>
      )}

      {triggerType === 'gitlab.tag_push' && (
        <PanelSection title="Tag Push 过滤条件">
          <div className="flex flex-col gap-3">
            <Field label="标签白名单（支持通配符）" hint="留空则匹配所有标签，例如 v*、release-*">
              <PatternTagInput
                value={asStringList(config.tag_patterns)}
                placeholder="输入 Tag 规则按回车添加，如 v*"
                disabled={readOnly}
                onChange={(tag_patterns) => patch({ tag_patterns })}
              />
            </Field>
            <Field label="排除标签（可选）">
              <PatternTagInput
                value={asStringList(config.tag_exclude_patterns)}
                placeholder="例如 *-alpha, *-beta"
                disabled={readOnly}
                onChange={(tag_exclude_patterns) => patch({ tag_exclude_patterns })}
              />
            </Field>
            <Checkbox
              checked={config.ignore_tag_delete !== false}
              disabled={readOnly}
              label="忽略删除标签事件"
              onChange={(checked) => patch({ ignore_tag_delete: checked })}
            />
          </div>
        </PanelSection>
      )}

      {triggerType === 'gitlab.pipeline' && (
        <PanelSection title="Pipeline 过滤条件">
          <div className="flex flex-col gap-3">
            <Field label="流水线状态">
              <MultiSelect
                value={asStringList(config.statuses).length > 0 ? asStringList(config.statuses) : ['success']}
                options={PIPELINE_STATUS_OPTIONS}
                disabled={readOnly}
                placeholder="选择触发状态"
                onChange={(statuses) => patch({ statuses })}
              />
            </Field>
            <Field label="分支 / 标签过滤（可选）">
              <PatternTagInput
                value={asStringList(config.ref_patterns)}
                placeholder="例如 main, release/*, v*"
                disabled={readOnly}
                onChange={(ref_patterns) => patch({ ref_patterns })}
              />
            </Field>
            <Field label="触发来源过滤（可选）">
              <MultiSelect
                value={asStringList(config.sources)}
                options={PIPELINE_SOURCE_OPTIONS}
                disabled={readOnly}
                placeholder="留空不限制来源"
                onChange={(sources) => patch({ sources })}
              />
            </Field>
          </div>
        </PanelSection>
      )}

      {triggerType === 'gitlab.release' && (
        <PanelSection title="Release 过滤条件">
          <div className="flex flex-col gap-3">
            <Field label="发布动作">
              <MultiSelect
                value={asStringList(config.actions).length > 0 ? asStringList(config.actions) : ['create']}
                options={RELEASE_ACTION_OPTIONS}
                disabled={readOnly}
                placeholder="选择 Release 动作"
                onChange={(actions) => patch({ actions })}
              />
            </Field>
            <Field label="关联标签过滤（可选）">
              <PatternTagInput
                value={asStringList(config.tag_patterns)}
                placeholder="例如 v*, release-*"
                disabled={readOnly}
                onChange={(tag_patterns) => patch({ tag_patterns })}
              />
            </Field>
          </div>
        </PanelSection>
      )}
    </div>
  )
}
