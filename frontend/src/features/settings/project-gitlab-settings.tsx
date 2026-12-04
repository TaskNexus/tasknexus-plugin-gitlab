import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Alert,
  Button,
  Checkbox,
  errorMessage,
  Field,
  FieldGroup,
  Input,
  Loading,
  Panel,
  pluginKeys,
  pluginsApi,
  toast,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { gitlabKeys, type GitLabProjectConfig } from '@/service/gitlab'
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
  const [initialized, setInitialized] = useState(false)

  useEffect(() => {
    setInitialized(false)
    setClientSecret('')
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
    (JSON.stringify(form) !== JSON.stringify(baseline) || clientSecret.trim().length > 0)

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
    mutationFn: () =>
      pluginsApi.updateProjectConfig<GitLabProjectConfig>(projectId, 'gitlab', {
        base_url: trimTrailingSlashes(form.base_url || DEFAULT_BASE_URL),
        client_id: form.client_id.trim(),
        redirect_uri: form.redirect_uri.trim(),
        scopes: form.scopes.join(' '),
        client_secret: clientSecret.trim() || configQuery.data?.config?.client_secret || '',
      }),
    onSuccess: (response) => {
      const next = formFromConfig(response.config)
      queryClient.setQueryData(pluginKeys.projectConfig(projectId, 'gitlab'), response)
      void queryClient.invalidateQueries({ queryKey: gitlabKeys.all })
      setClientSecret('')
      setForm(next)
      setBaseline(next)
      toast.success(t('saved'))
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('saveFailed')))
    },
  })

  if (configQuery.isPending) {
    return <Loading className="py-12" />
  }

  if (configQuery.isError) {
    return (
      <Alert tone="error" title={t('loadFailed')}>
        {errorMessage(configQuery.error)}
      </Alert>
    )
  }

  const maskedSecret = configQuery.data?.config?.client_secret ?? ''

  return (
    <div className="flex flex-col gap-6 pb-8">
      <Panel className="p-5">
        <FieldGroup title={t('appTitle')} description={t('appDescription')}>
          <Field label="GitLab Base URL" hint={t('baseUrlHint')}>
            <Input
              value={form.base_url}
              placeholder={DEFAULT_BASE_URL}
              onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                update({ base_url: event.target.value })
              }
            />
          </Field>
          <Field label="Client ID">
            <Input
              value={form.client_id}
              placeholder="GitLab OAuth Application ID"
              onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                update({ client_id: event.target.value })
              }
            />
          </Field>
          <Field
            label="Client Secret"
            hint={maskedSecret ? t('secretHint', { masked: maskedSecret }) : undefined}
          >
            <Input
              type="password"
              value={clientSecret}
              placeholder={maskedSecret || t('secretPlaceholder')}
              onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                setClientSecret(event.target.value)
              }
            />
          </Field>
          <Field
            label="Redirect URI"
            hint={t('redirectUriHint')}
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
        </FieldGroup>
      </Panel>

      <Panel className="p-5">
        <FieldGroup
          title={t('scopesTitle')}
          description={t('scopesHint', { count: form.scopes.length })}
          action={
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
          <div className="divide-y divide-divider-subtle overflow-hidden rounded-xl border-[0.5px] border-components-panel-border bg-components-panel-bg">
            {allGitlabScopes.map((scope) => (
              <label
                key={scope}
                className="flex cursor-pointer items-start gap-3 px-3 py-2 hover:bg-state-base-hover"
              >
                <Checkbox
                  className="mt-0.5"
                  checked={form.scopes.includes(scope)}
                  onChange={(checked: boolean) => toggleScope(scope, checked)}
                />
                <span className="min-w-0">
                  <span className="block text-text-secondary code-sm-regular">{scope}</span>
                  <span className="block text-text-tertiary system-xs-regular">
                    {t(`scopes.${scope}`)}
                  </span>
                </span>
              </label>
            ))}
          </div>
        </FieldGroup>
      </Panel>

      <div className="flex justify-end">
        <Button
          variant="primary"
          disabled={!dirty}
          loading={saveMutation.isPending}
          onClick={() => saveMutation.mutate()}
        >
          {t('save')}
        </Button>
      </div>
    </div>
  )
}
