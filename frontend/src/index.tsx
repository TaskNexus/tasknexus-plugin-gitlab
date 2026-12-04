import { buildPluginConfigPath, definePlugin } from '@tasknexus/plugin-sdk'
import { GitLabCallbackPage } from '@/features/auth/gitlab-callback-page'
import { GitLabBindingsCard } from '@/features/personal/gitlab-bindings-card'
import { ProjectGitLabSettingsPanel } from '@/features/settings/project-gitlab-settings'
import { gitlabLocale, gitlabSettingsLocale } from '@/locales'
import { gitlabApi, gitlabKeys } from '@/service/gitlab'
import './style.css'

const gitlabPlugin = definePlugin({
  id: 'gitlab',
  version: '1.0.0',
  publicRoutes: [
    {
      path: 'auth/gitlab/callback',
      handle: { name: 'gitlab-callback' },
      element: <GitLabCallbackPage />,
    },
  ],
  settings: {
    project: [
      {
        key: 'oauth',
        labelKey: 'nav.project',
        titleKey: 'projectTitle',
        descriptionKey: 'projectDescription',
        namespace: 'gitlabSettings',
        icon: 'icon-[ri--gitlab-line]',
        wide: true,
        component: ProjectGitLabSettingsPanel,
      },
    ],
  },
  personalIntegrations: [
    {
      key: 'gitlab',
      component: GitLabBindingsCard,
    },
  ],
  thirdPartyAccounts: [
    {
      key: 'gitlab',
      labelKey: 'account.label',
      namespace: 'gitlab',
      icon: 'icon-[ri--gitlab-line]',
      statusQueryKey: (projectId) => gitlabKeys.status(projectId),
      fetchBindingStatus: async (projectId) => {
        if (!projectId) return { bound: false, configured: false }
        const status = await gitlabApi.status(projectId)
        return {
          bound: status.bound === true,
          configured: status.configured !== false,
        }
      },
      configurePath: (projectId) =>
        buildPluginConfigPath('gitlab', {
          scope: 'project',
          section: 'oauth',
          projectId,
        }),
    },
  ],
  locales: {
    zh: {
      gitlab: gitlabLocale.zh,
      gitlabSettings: gitlabSettingsLocale.zh,
    },
    en: {
      gitlab: gitlabLocale.en,
      gitlabSettings: gitlabSettingsLocale.en,
    },
  },
})

export default gitlabPlugin
