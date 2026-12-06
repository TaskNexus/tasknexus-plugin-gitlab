import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import {
  Badge,
  buildPluginConfigPath,
  Button,
  formatParamValueForTextInput,
  normalizeGitRepoUrlForMatch,
  SearchableSelect,
  TemplateInput,
  useCurrentProjectId,
  useProjectGitRepositories,
  type PluginParamControlInputProps,
  type ProjectGitRepository,
} from '@tasknexus/plugin-sdk'

const TEMPLATE_PATTERN = /\$\{[^}]+\}/
const TEMPLATE_HINT = '${...}'

function useDebouncedKeyword(keyword: string, delay = 250) {
  const [debounced, setDebounced] = useState(keyword)
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(keyword), delay)
    return () => window.clearTimeout(timer)
  }, [keyword, delay])
  return debounced
}

function useScopedGitRepositories(projectId?: number | string | null) {
  const fallbackProjectId = useCurrentProjectId()
  const resolvedProjectId =
    projectId !== undefined && projectId !== null && String(projectId).trim() !== ''
      ? projectId
      : fallbackProjectId
  const [keyword, setKeyword] = useState('')
  const debounced = useDebouncedKeyword(keyword)
  const query = useProjectGitRepositories(resolvedProjectId, debounced)
  const cacheRef = useRef<Map<string, ProjectGitRepository>>(new Map())

  const liveRepositories = query.data?.repositories ?? []
  for (const repo of liveRepositories) {
    cacheRef.current.set(String(repo.id), repo)
    cacheRef.current.set(normalizeGitRepoUrlForMatch(repo.repo_url), repo)
  }

  return {
    projectId: resolvedProjectId,
    configured: query.data?.configured === true,
    repositories: liveRepositories,
    knownById: (id: string) => cacheRef.current.get(id),
    knownByUrl: (url: string) => cacheRef.current.get(normalizeGitRepoUrlForMatch(url)),
    loading: query.isFetching,
    isError: query.isError,
    setKeyword,
    refetch: query.refetch,
  }
}

function parseRepoUrlsList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => String(item ?? '').trim()).filter(Boolean)
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed || TEMPLATE_PATTERN.test(trimmed)) return []
    try {
      const parsed = JSON.parse(trimmed)
      if (Array.isArray(parsed)) {
        return parsed.map((item) => String(item ?? '').trim()).filter(Boolean)
      }
    } catch {
      return trimmed
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
    }
  }
  return []
}

function UnconfiguredNotice({ projectId }: { projectId: number | string | null }) {
  const { t } = useTranslation('gitlab')
  const configPath = projectId
    ? buildPluginConfigPath('gitlab', { scope: 'project', section: 'oauth', projectId })
    : ''
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-text-tertiary system-xs-regular">
      <span>{t('paramControl.unconfiguredHint')}</span>
      {configPath && (
        <Link to={configPath} className="text-text-accent hover:underline">
          {t('paramControl.goToConfig')}
        </Link>
      )}
    </div>
  )
}

export function GitLabProjectIdInput({
  value,
  onChange,
  placeholder,
  projectId,
  variables,
  disabled,
}: PluginParamControlInputProps) {
  const { t } = useTranslation('gitlab')
  const repoState = useScopedGitRepositories(projectId)
  const textValue = formatParamValueForTextInput(value)
  const isTemplate = TEMPLATE_PATTERN.test(textValue)
  const numericId = !isTemplate && /^\d+$/.test(textValue.trim()) ? textValue.trim() : ''

  const options = useMemo(() => {
    const mapped = repoState.repositories.map((repo) => ({
      value: String(repo.id),
      label: repo.full_path,
      description: `#${repo.id} · ${repo.repo_url}`,
      icon: 'icon-[ri--gitlab-line]',
    }))
    if (numericId && !mapped.some((item) => item.value === numericId)) {
      const cached = repoState.knownById(numericId)
      mapped.unshift({
        value: numericId,
        label: cached ? cached.full_path : `#${numericId}`,
        description: cached ? `#${cached.id} · ${cached.repo_url}` : `#${numericId}`,
        icon: 'icon-[ri--gitlab-line]',
      })
    }
    return mapped
  }, [repoState.repositories, numericId, repoState])

  const handleManualChange = (raw: string) => {
    const trimmed = raw.trim()
    if (!trimmed) {
      onChange('')
      return
    }
    if (!TEMPLATE_PATTERN.test(trimmed) && /^\d+$/.test(trimmed)) {
      onChange(Number(trimmed))
      return
    }
    onChange(raw)
  }

  return (
    <div className="flex flex-col gap-1.5">
      {repoState.configured && (
        <div className="flex items-center gap-1.5">
          <div className="min-w-0 flex-1">
            <SearchableSelect
              value={numericId || null}
              options={options}
              loading={repoState.loading}
              disabled={disabled}
              clearable
              placeholder={t('paramControl.selectRepo')}
              searchPlaceholder={t('paramControl.searchRepo')}
              emptyText={t('paramControl.emptyRepos')}
              onSearchChange={repoState.setKeyword}
              onChange={(selected: string | null) => {
                if (!selected) {
                  onChange('')
                  return
                }
                const parsed = Number(selected)
                onChange(Number.isFinite(parsed) ? parsed : selected)
              }}
            />
          </div>
          <Button
            size="medium"
            variant="secondary"
            disabled={disabled || repoState.loading}
            onClick={() => void repoState.refetch()}
          >
            {t('paramControl.refresh')}
          </Button>
        </div>
      )}
      <TemplateInput
        value={textValue}
        onChange={handleManualChange}
        variables={variables}
        disabled={disabled}
        placeholder={
          placeholder ?? t('paramControl.manualProjectPlaceholder', { template: TEMPLATE_HINT })
        }
      />
      {!repoState.configured && !repoState.loading && (
        <UnconfiguredNotice projectId={repoState.projectId} />
      )}
      {repoState.isError && (
        <p className="text-text-warning system-xs-regular">{t('paramControl.loadFailed')}</p>
      )}
    </div>
  )
}

export function GitLabRepositoryUrlInput({
  value,
  onChange,
  placeholder,
  projectId,
  variables,
  disabled,
}: PluginParamControlInputProps) {
  const { t } = useTranslation('gitlab')
  const repoState = useScopedGitRepositories(projectId)
  const textValue = formatParamValueForTextInput(value)
  const isTemplate = TEMPLATE_PATTERN.test(textValue)
  const normalizedCurrent = !isTemplate ? normalizeGitRepoUrlForMatch(textValue) : ''

  const { options, matchedValue } = useMemo(() => {
    let resolvedValue: string | null = null
    const mapped = repoState.repositories.map((repo) => {
      if (normalizedCurrent && normalizeGitRepoUrlForMatch(repo.repo_url) === normalizedCurrent) {
        resolvedValue = repo.repo_url
      }
      return {
        value: repo.repo_url,
        label: repo.full_path,
        description: repo.repo_url,
        icon: 'icon-[ri--gitlab-line]',
      }
    })
    if (textValue.trim() && !isTemplate && !resolvedValue) {
      const cached = repoState.knownByUrl(textValue)
      resolvedValue = cached ? cached.repo_url : textValue.trim()
      mapped.unshift({
        value: resolvedValue,
        label: cached ? cached.full_path : textValue.trim(),
        description: resolvedValue,
        icon: 'icon-[ri--gitlab-line]',
      })
    }
    return { options: mapped, matchedValue: resolvedValue }
  }, [repoState.repositories, textValue, isTemplate, normalizedCurrent, repoState])

  return (
    <div className="flex flex-col gap-1.5">
      {repoState.configured && (
        <div className="flex items-center gap-1.5">
          <div className="min-w-0 flex-1">
            <SearchableSelect
              value={matchedValue}
              options={options}
              loading={repoState.loading}
              disabled={disabled}
              clearable
              placeholder={t('paramControl.selectRepo')}
              searchPlaceholder={t('paramControl.searchRepo')}
              emptyText={t('paramControl.emptyRepos')}
              onSearchChange={repoState.setKeyword}
              onChange={(selected: string | null) => onChange(selected ?? '')}
            />
          </div>
          <Button
            size="medium"
            variant="secondary"
            disabled={disabled || repoState.loading}
            onClick={() => void repoState.refetch()}
          >
            {t('paramControl.refresh')}
          </Button>
        </div>
      )}
      <TemplateInput
        value={textValue}
        onChange={(next: string) => onChange(next)}
        variables={variables}
        disabled={disabled}
        placeholder={
          placeholder ?? t('paramControl.manualRepoPlaceholder', { template: TEMPLATE_HINT })
        }
      />
      {!repoState.configured && !repoState.loading && (
        <UnconfiguredNotice projectId={repoState.projectId} />
      )}
      {repoState.isError && (
        <p className="text-text-warning system-xs-regular">{t('paramControl.loadFailed')}</p>
      )}
    </div>
  )
}

export function GitLabRepositoriesInput({
  value,
  onChange,
  placeholder,
  projectId,
  variables,
  disabled,
}: PluginParamControlInputProps) {
  const { t } = useTranslation('gitlab')
  const repoState = useScopedGitRepositories(projectId)
  const textValue = formatParamValueForTextInput(value)
  const isTemplate = typeof value === 'string' && TEMPLATE_PATTERN.test(value)
  const selectedUrls = useMemo(() => (isTemplate ? [] : parseRepoUrlsList(value)), [value, isTemplate])

  const options = useMemo(() => {
    const mapped = repoState.repositories.map((repo) => ({
      value: repo.repo_url,
      label: repo.full_path,
      description: repo.repo_url,
      icon: 'icon-[ri--gitlab-line]',
    }))
    const seenNormalized = new Set(mapped.map((item) => normalizeGitRepoUrlForMatch(item.value)))
    for (const url of selectedUrls) {
      const normalized = normalizeGitRepoUrlForMatch(url)
      if (!seenNormalized.has(normalized)) {
        const cached = repoState.knownByUrl(url)
        mapped.unshift({
          value: url,
          label: cached ? cached.full_path : url,
          description: url,
          icon: 'icon-[ri--gitlab-line]',
        })
        seenNormalized.add(normalized)
      }
    }
    return mapped
  }, [repoState.repositories, selectedUrls, repoState])

  const normalizedSelectedForSelect = useMemo(() => {
    const byNormalized = new Map(
      options.map((option) => [normalizeGitRepoUrlForMatch(option.value), option.value]),
    )
    return selectedUrls.map((url) => byNormalized.get(normalizeGitRepoUrlForMatch(url)) ?? url)
  }, [options, selectedUrls])

  const removeUrl = (target: string) => {
    const targetNorm = normalizeGitRepoUrlForMatch(target)
    onChange(selectedUrls.filter((item) => normalizeGitRepoUrlForMatch(item) !== targetNorm))
  }

  const handleManualChange = (raw: string) => {
    const trimmed = raw.trim()
    if (!trimmed) {
      onChange([])
      return
    }
    if (TEMPLATE_PATTERN.test(trimmed)) {
      onChange(raw)
      return
    }
    try {
      const parsed = JSON.parse(trimmed)
      if (Array.isArray(parsed)) {
        onChange(parsed.map((item) => String(item ?? '').trim()).filter(Boolean))
        return
      }
    } catch {
      onChange(raw)
      return
    }
    onChange(raw)
  }

  return (
    <div className="flex flex-col gap-1.5">
      {repoState.configured && (
        <div className="flex items-center gap-1.5">
          <div className="min-w-0 flex-1">
            <SearchableSelect
              multiple
              value={normalizedSelectedForSelect}
              options={options}
              loading={repoState.loading}
              disabled={disabled}
              clearable
              placeholder={t('paramControl.selectRepos')}
              searchPlaceholder={t('paramControl.searchRepo')}
              emptyText={t('paramControl.emptyRepos')}
              onSearchChange={repoState.setKeyword}
              onChange={(next: string[]) => onChange(next)}
            />
          </div>
          <Button
            size="medium"
            variant="secondary"
            disabled={disabled || repoState.loading}
            onClick={() => void repoState.refetch()}
          >
            {t('paramControl.refresh')}
          </Button>
        </div>
      )}
      {selectedUrls.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {selectedUrls.map((url) => {
            const matched = repoState.knownByUrl(url)
            const display = matched?.full_path || url
            return (
              <Badge key={url} className="inline-flex items-center gap-1">
                <span className="max-w-60 truncate">{display}</span>
                {!disabled && (
                  <button
                    type="button"
                    aria-label={`移除 ${display}`}
                    className="inline-flex items-center text-text-tertiary hover:text-text-destructive"
                    onClick={() => removeUrl(url)}
                  >
                    <span className="icon-[ri--close-line] size-3" />
                  </button>
                )}
              </Badge>
            )
          })}
        </div>
      )}
      <TemplateInput
        value={textValue}
        onChange={handleManualChange}
        variables={variables}
        disabled={disabled}
        placeholder={
          placeholder ?? t('paramControl.manualReposPlaceholder', { template: TEMPLATE_HINT })
        }
      />
      {!repoState.configured && !repoState.loading && (
        <UnconfiguredNotice projectId={repoState.projectId} />
      )}
      {repoState.isError && (
        <p className="text-text-warning system-xs-regular">{t('paramControl.loadFailed')}</p>
      )}
    </div>
  )
}
