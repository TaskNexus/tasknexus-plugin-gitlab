import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import {
  Alert,
  Avatar,
  Badge,
  buildPluginConfigPath,
  Button,
  confirm,
  EmptyState,
  errorMessage,
  formatDateTime,
  Loading,
  Panel,
  toast,
} from '@tasknexus/plugin-sdk'
import { gitlabApi, gitlabKeys, type GitLabProjectBinding } from '@/service/gitlab'

export const GITLAB_OAUTH_STATE_KEY = 'gitlab_oauth_state'

export function GitLabBindingsCard() {
  const { t } = useTranslation('gitlab')
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [params, setParams] = useSearchParams()
  const handledRef = useRef(false)

  const accountsQuery = useQuery({
    queryKey: gitlabKeys.accounts(),
    queryFn: gitlabApi.accounts,
  })

  useEffect(() => {
    if (params.get('gitlab') !== 'bound' || handledRef.current) return
    handledRef.current = true
    toast.success(t('personal.boundSuccess'))
    void queryClient.invalidateQueries({ queryKey: gitlabKeys.all })
    const next = new URLSearchParams(params)
    next.delete('gitlab')
    setParams(next, { replace: true })
  }, [params, setParams, queryClient, t])

  const bindMutation = useMutation({
    mutationFn: (projectId: number) => gitlabApi.loginUrl(projectId),
    onSuccess: (data) => {
      if (data.state) sessionStorage.setItem(GITLAB_OAUTH_STATE_KEY, data.state)
      window.location.href = data.authorize_url
    },
    onError: (error) => {
      toast.error(errorMessage(error))
    },
  })

  const unbindMutation = useMutation({
    mutationFn: (item: GitLabProjectBinding) => gitlabApi.unbind(item.project_id),
    onSuccess: (_data, item) => {
      void queryClient.invalidateQueries({ queryKey: gitlabKeys.all })
      toast.success(t('personal.unbindSuccess', { project: item.project_name }))
    },
    onError: (error) => {
      toast.error(errorMessage(error))
    },
  })

  const requestUnbind = async (item: GitLabProjectBinding) => {
    const ok = await confirm({
      title: t('personal.unbindTitle', { project: item.project_name }),
      description: t('personal.unbindDescription'),
      confirmText: t('personal.unbind'),
    })
    if (ok) unbindMutation.mutate(item)
  }

  const items = accountsQuery.data ?? []
  const boundCount = items.filter((item) => item.bound).length

  return (
    <Panel className="overflow-hidden">
      <div className="flex items-center justify-between gap-3 border-b border-divider-subtle px-5 py-4">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-badge-orange-bg text-badge-orange-text">
            <span className="icon-[ri--gitlab-fill] size-5" />
          </span>
          <div className="min-w-0">
            <div className="text-text-primary system-md-semibold">{t('personal.title')}</div>
            <div className="text-text-tertiary system-xs-regular">{t('personal.description')}</div>
          </div>
        </div>
        {items.length > 0 && (
          <Badge size="medium" tone={boundCount > 0 ? 'green' : 'gray'}>
            {t('personal.summaryBadge', { bound: boundCount, total: items.length })}
          </Badge>
        )}
      </div>

      <div className="p-5">
        {accountsQuery.isPending ? (
          <Loading className="min-h-24" />
        ) : accountsQuery.isError ? (
          <Alert tone="error" title={t('personal.loadFailed')}>
            {errorMessage(accountsQuery.error)}
          </Alert>
        ) : items.length === 0 ? (
          <EmptyState
            icon="icon-[ri--gitlab-line]"
            title={t('personal.emptyTitle')}
            description={t('personal.emptyDescription')}
            action={
              <Button
                size="small"
                variant="secondary"
                onClick={() => navigate(buildPluginConfigPath('gitlab', { scope: 'project' }))}
              >
                {t('personal.goToConfig')}
              </Button>
            }
          />
        ) : (
          <div className="flex flex-col gap-4">
            {items.map((item) => {
              const bindingThis =
                bindMutation.isPending && bindMutation.variables === item.project_id
              const unbindingThis =
                unbindMutation.isPending && unbindMutation.variables?.project_id === item.project_id
              const busy = bindingThis || unbindingThis

              return (
                <div
                  key={item.project_id}
                  className="flex flex-col gap-4 rounded-xl border-[0.5px] border-divider-subtle bg-background-section/50 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="icon-[ri--folder-3-line] size-4 shrink-0 text-text-accent" />
                      <span className="truncate text-text-primary system-sm-semibold">
                        {item.project_name}
                      </span>
                      {item.base_url && (
                        <span className="truncate text-text-tertiary system-xs-regular">
                          {item.base_url}
                        </span>
                      )}
                    </div>
                    <Badge
                      size="small"
                      tone={item.bound ? 'green' : item.configured ? 'gray' : 'orange'}
                    >
                      {item.bound
                        ? t('personal.bound')
                        : item.configured
                          ? t('personal.unbound')
                          : t('personal.unconfigured')}
                    </Badge>
                  </div>

                  {item.bound ? (
                    <>
                      <BindingProfile binding={item} />
                      <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2 system-xs-regular">
                        <dt className="text-text-tertiary">{t('personal.baseUrl')}</dt>
                        <dd className="break-all text-text-secondary">{item.base_url || '-'}</dd>
                        <dt className="text-text-tertiary">{t('personal.scope')}</dt>
                        <dd className="break-all text-text-secondary">{item.scope || '-'}</dd>
                        <dt className="text-text-tertiary">{t('personal.expiresAt')}</dt>
                        <dd className="text-text-secondary">{formatDateTime(item.expires_at)}</dd>
                        <dt className="text-text-tertiary">{t('personal.updatedAt')}</dt>
                        <dd className="text-text-secondary">{formatDateTime(item.updated_at)}</dd>
                      </dl>
                      <div className="flex items-center justify-end gap-2 border-t border-divider-subtle pt-3">
                        <Button
                          size="small"
                          tone="destructive"
                          disabled={busy}
                          loading={unbindingThis}
                          onClick={() => void requestUnbind(item)}
                        >
                          {t('personal.unbind')}
                        </Button>
                        {item.configured && (
                          <Button
                            size="small"
                            variant="primary"
                            disabled={busy}
                            loading={bindingThis}
                            onClick={() => bindMutation.mutate(item.project_id)}
                          >
                            {t('personal.reauthorize')}
                          </Button>
                        )}
                      </div>
                    </>
                  ) : (
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <p className="text-text-tertiary system-xs-regular">
                        {t('personal.unboundHint')}
                      </p>
                      <Button
                        size="small"
                        variant="primary"
                        disabled={busy || !item.configured}
                        loading={bindingThis}
                        onClick={() => bindMutation.mutate(item.project_id)}
                      >
                        <span className="icon-[ri--gitlab-line] size-4" />
                        {t('personal.bind')}
                      </Button>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>
    </Panel>
  )
}

function BindingProfile({ binding }: { binding: GitLabProjectBinding }) {
  const name = binding.gitlab_name || binding.gitlab_username || 'GL'
  return (
    <div className="flex items-center gap-3">
      {binding.gitlab_avatar_url ? (
        <img
          src={binding.gitlab_avatar_url}
          alt=""
          className="size-10 shrink-0 rounded-full bg-background-section object-cover"
        />
      ) : (
        <Avatar name={binding.gitlab_username || name} size={32} className="size-10" />
      )}
      <div className="min-w-0">
        <div className="truncate text-text-primary system-sm-semibold">{name}</div>
        {binding.gitlab_web_url ? (
          <a
            href={binding.gitlab_web_url}
            target="_blank"
            rel="noopener noreferrer"
            className="block truncate text-text-accent system-xs-regular hover:underline"
          >
            @{binding.gitlab_username}
          </a>
        ) : (
          <div className="text-text-tertiary system-xs-regular">@{binding.gitlab_username}</div>
        )}
      </div>
    </div>
  )
}
