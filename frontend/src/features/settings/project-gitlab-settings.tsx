import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Checkbox,
  ConnectionTestBar,
  errorMessage,
  Field,
  Input,
  pluginKeys,
  pluginsApi,
  SaveBar,
  SecretField,
  SettingsQueryGuard,
  SettingsSection,
  toast,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import {
  gitlabApi,
  gitlabKeys,
  type GitLabProjectConfig,
  type GitLabTestTokenResult,
} from '@/service/gitlab'
import { allGitlabScopes, DEFAULT_GITLAB_SCOPES, normalizeGitlabScopes } from './gitlab-scopes'

const DEFAULT_BASE_URL = 'https://gitlab.com'

const defaultRedirectUri = () => `${window.location.origin}/auth/gitlab/callback`

function trimTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, '')
}

function formFromConfig(config?: Partial<GitLabProjectConfig> | null) {
  return {
    base_url: config?.base_url || DEFAULT_BASE_URL,
    client_id: config?.client_id ?? '',
    redirect_uri: config?.redirect_uri || defaultRedirectUri(),
    scopes: normalizeGitlabScopes(
      config?.scopes !== undefined ? config.scopes : DEFAULT_GITLAB_SCOPES,
    ),
  }
}

export function ProjectGitLabSettingsPanel({
  projectId,
  onDirtyChange,
}: PluginProjectSettingsSectionProps) {
  const { t } = useTranslation('gitlabSettings')
  const queryClient = useQueryClient()
  const configQuery = useQuery({
    queryKey: pluginKeys.projectConfig(projectId, 'gitlab'),
    queryFn: () => pluginsApi.getProjectConfig<GitLabProjectConfig>(projectId, 'gitlab'),
    enabled: Boolean(projectId),
  })

  const [form, setForm] = useState(() => formFromConfig(null))
  const [baseline, setBaseline] = useState(() => formFromConfig(null))
  const [clientSecret, setClientSecret] = useState('')
  const [accessToken, setAccessToken] = useState('')
  const [clearAccessToken, setClearAccessToken] = useState(false)
  const [testResult, setTestResult] = useState<
    | { ok: true; data: GitLabTestTokenResult }
    | { ok: false; message: string }
    | null
  >(null)
  const [initialized, setInitialized] = useState(false)

  useEffect(() => {
    setInitialized(false)
    setClientSecret('')
    setAccessToken('')
    setClearAccessToken(false)
    setTestResult(null)
  }, [projectId])

  useEffect(() => {
    if (!configQuery.data || initialized) return
    const next = formFromConfig(configQuery.data.config)
    setForm(next)
    setBaseline(next)
    setInitialized(true)
  }, [configQuery.data, initialized])

  const dirty =
    initialized &&
    (JSON.stringify(form) !== JSON.stringify(baseline) ||
      clientSecret.trim().length > 0 ||
      accessToken.trim().length > 0 ||
      clearAccessToken)

  useEffect(() => {
    onDirtyChange(dirty)
    return () => onDirtyChange(false)
  }, [dirty, onDirtyChange])

  const update = (patch: Partial<typeof form>) =>
    setForm((current) => ({ ...current, ...patch }))

  const toggleScope = (scope: string, checked: boolean) => {
    const selected = new Set(form.scopes)
    if (checked) selected.add(scope)
    else selected.delete(scope)
    update({ scopes: allGitlabScopes.filter((item) => selected.has(item)) })
  }

  const saveMutation = useMutation({
    mutationFn: () => {
      const payload: GitLabProjectConfig = {
        base_url: trimTrailingSlashes(form.base_url || DEFAULT_BASE_URL),
        client_id: form.client_id.trim(),
        redirect_uri: form.redirect_uri.trim(),
        scopes: form.scopes.join(' '),
        client_secret: clientSecret.trim() || configQuery.data?.config?.client_secret || '',
      }
      if (clearAccessToken) {
        payload.clear_access_token = true
      } else if (accessToken.trim()) {
        payload.access_token = accessToken.trim()
      }
      return pluginsApi.updateProjectConfig<GitLabProjectConfig>(projectId, 'gitlab', payload)
    },
    onSuccess: (response) => {
      const next = formFromConfig(response.config)
      queryClient.setQueryData(pluginKeys.projectConfig(projectId, 'gitlab'), response)
      void queryClient.invalidateQueries({ queryKey: gitlabKeys.all })
      void queryClient.invalidateQueries({ queryKey: ['params-support'] })
      setClientSecret('')
      setAccessToken('')
      setClearAccessToken(false)
      setForm(next)
      setBaseline(next)
      toast.success(t('saved'))
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('saveFailed')))
    },
  })

  const testTokenMutation = useMutation({
    mutationFn: () =>
      gitlabApi.testToken(projectId, {
        base_url: trimTrailingSlashes(form.base_url || DEFAULT_BASE_URL),
        access_token: clearAccessToken ? '' : accessToken.trim(),
      }),
    onSuccess: (data) => {
      setTestResult({ ok: true, data })
    },
    onError: (error) => {
      setTestResult({ ok: false, message: errorMessage(error, t('testTokenFailedTitle')) })
    },
  })

  const savedConfig = configQuery.data?.config
  const maskedSecret = savedConfig?.client_secret ?? ''
  const maskedAccessToken = savedConfig?.access_token ?? ''
  const hasSavedAccessToken = Boolean(savedConfig?.has_access_token || maskedAccessToken)
  const canTestToken = Boolean(accessToken.trim() || (hasSavedAccessToken && !clearAccessToken))

  const handleReset = () => {
    setForm(baseline)
    setClientSecret('')
    setAccessToken('')
    setClearAccessToken(false)
    setTestResult(null)
  }

  return (
    <SettingsQueryGuard
      isLoading={configQuery.isPending}
      isError={configQuery.isError}
      error={configQuery.error}
      errorTitle={t('loadFailed')}
      onRetry={() => void configQuery.refetch()}
    >
      <div className="flex flex-col gap-5">
        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-2">
        <SettingsSection
          icon="icon-[ri--gitlab-line]"
          iconTone="accent"
          title={t('instanceTitle')}
          description={t('instanceDescription')}
        >
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Field label="GitLab Base URL" hint={t('baseUrlHint')}>
              <Input
                value={form.base_url}
                placeholder={DEFAULT_BASE_URL}
                onChange={(event: React.ChangeEvent<HTMLInputElement>) => {
                  setTestResult(null)
                  update({ base_url: event.target.value })
                }}
              />
            </Field>
            <SecretField
              label={t('accessTokenLabel')}
              value={accessToken}
              masked={clearAccessToken ? '' : maskedAccessToken}
              configured={!clearAccessToken && hasSavedAccessToken}
              hint={clearAccessToken ? t('accessTokenClearedHint') : undefined}
              placeholder={
                clearAccessToken || !hasSavedAccessToken ? t('accessTokenPlaceholder') : undefined
              }
              clearLabel={t('clearAccessToken')}
              onClear={
                hasSavedAccessToken && !clearAccessToken
                  ? () => {
                      setAccessToken('')
                      setClearAccessToken(true)
                      setTestResult(null)
                    }
                  : undefined
              }
              onChange={(value: string) => {
                setAccessToken(value)
                if (clearAccessToken) setClearAccessToken(false)
                setTestResult(null)
              }}
            />
          </div>

          <ConnectionTestBar
            status={testResult ? (testResult.ok ? 'success' : 'error') : 'idle'}
            title={
              testResult
                ? testResult.ok
                  ? t('testTokenSuccessTitle')
                  : t('testTokenFailedTitle')
                : t('testTokenIdleTitle')
            }
            description={
              testResult
                ? testResult.ok
                  ? t('testTokenSuccessDetail', {
                      baseUrl: testResult.data.base_url,
                      count: testResult.data.repository_count,
                      user: testResult.data.username
                        ? t('testTokenUserSuffix', { username: testResult.data.username })
                        : '',
                    })
                  : testResult.message
                : t('testTokenIdleDescription')
            }
            badge={
              testResult?.ok
                ? t('testTokenRepoBadge', { count: testResult.data.repository_count })
                : undefined
            }
            actionLabel={testTokenMutation.isPending ? t('testingToken') : t('testToken')}
            loading={testTokenMutation.isPending}
            disabled={!canTestToken}
            onTest={() => testTokenMutation.mutate()}
          />
        </SettingsSection>

        <SettingsSection
          icon="icon-[ri--key-2-line]"
          iconTone="neutral"
          title={t('appTitle')}
          description={t('appDescription')}
        >
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Field label="Client ID">
              <Input
                value={form.client_id}
                placeholder="GitLab OAuth Application ID"
                onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                  update({ client_id: event.target.value })
                }
              />
            </Field>
            <SecretField
              label="Client Secret"
              value={clientSecret}
              masked={maskedSecret}
              configured={savedConfig?.has_client_secret}
              placeholder={maskedSecret ? undefined : t('secretPlaceholder')}
              onChange={setClientSecret}
            />
            <Field
              label="Redirect URI"
              hint={t('redirectUriHint')}
              className="md:col-span-2"
              action={
                <Button
                  size="small"
                  variant="ghost-accent"
                  onClick={() => update({ redirect_uri: defaultRedirectUri() })}
                >
                  {t('useCurrentCallback')}
                </Button>
              }
            >
              <Input
                value={form.redirect_uri}
                placeholder="http://your-domain/auth/gitlab/callback"
                onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                  update({ redirect_uri: event.target.value })
                }
              />
            </Field>
          </div>
        </SettingsSection>
        </div>

        <SettingsSection
          icon="icon-[ri--shield-keyhole-line]"
          iconTone="neutral"
          title={t('scopesTitle')}
          description={t('scopesHint', { count: form.scopes.length })}
          badge={
            <Badge tone={form.scopes.length > 0 ? 'accent' : 'gray'} className="tabular-nums">
              {`${form.scopes.length} / ${allGitlabScopes.length}`}
            </Badge>
          }
          actions={
            <div className="flex items-center gap-1">
              <Button
                size="small"
                variant="ghost-accent"
                onClick={() => update({ scopes: allGitlabScopes })}
              >
                {t('selectAll')}
              </Button>
              <Button size="small" variant="ghost" onClick={() => update({ scopes: [] })}>
                {t('clearAll')}
              </Button>
            </div>
          }
        >
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3">
            {allGitlabScopes.map((scope) => (
              <label
                key={scope}
                className="flex cursor-pointer items-start gap-2.5 rounded-lg border-[0.5px] border-components-panel-border bg-background-section px-3 py-2 transition-colors hover:bg-state-base-hover"
              >
                <Checkbox
                  className="mt-0.5 shrink-0"
                  checked={form.scopes.includes(scope)}
                  onChange={(checked: boolean) => toggleScope(scope, checked)}
                />
                <span className="min-w-0">
                  <span className="block text-text-primary system-sm-medium">{scope}</span>
                  <span className="block text-text-tertiary system-xs-regular">
                    {t(`scopes.${scope}`)}
                  </span>
                </span>
              </label>
            ))}
          </div>
        </SettingsSection>

        <SaveBar
          dirty={dirty}
          loading={saveMutation.isPending}
          label={t('save')}
          disableWhenClean
          onSave={() => saveMutation.mutate()}
          onReset={handleReset}
        />
      </div>
    </SettingsQueryGuard>
  )
}
