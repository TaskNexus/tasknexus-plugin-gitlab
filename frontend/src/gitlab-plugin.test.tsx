import '@testing-library/jest-dom/vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { http, pluginsApi, useProjectGitRepositories } from '@tasknexus/plugin-sdk'
import { GitLabCallbackPage } from '@/features/auth/gitlab-callback-page'
import {
  GitLabProjectIdInput,
  GitLabRepositoriesInput,
  GitLabRepositoryUrlInput,
} from '@/features/param-control/gitlab-repository-inputs'
import { GitLabBindingsCard } from '@/features/personal/gitlab-bindings-card'
import { ProjectGitLabSettingsPanel } from '@/features/settings/project-gitlab-settings'
import gitlabPlugin from '@/index'
import { gitlabLocale, gitlabSettingsLocale } from '@/locales'

beforeAll(async () => {
  await i18n.use(initReactI18next).init({
    lng: 'zh',
    fallbackLng: 'zh',
    interpolation: { prefix: '{', suffix: '}', escapeValue: false },
    resources: {
      zh: {
        gitlab: gitlabLocale.zh,
        gitlabSettings: gitlabSettingsLocale.zh,
      },
    },
  })
})

function renderWithProviders(element: React.ReactElement, initialEntry = '/') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <QueryClientProvider client={client}>{element}</QueryClientProvider>
    </MemoryRouter>,
  )
}

describe('tasknexus-plugin-gitlab', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    sessionStorage.clear()
  })

  it('exports project settings, personal integration, callback route, and third-party account provider', () => {
    expect(gitlabPlugin.id).toBe('gitlab')
    expect(gitlabPlugin.settings?.project).toHaveLength(1)
    expect(gitlabPlugin.settings?.project?.[0]?.group).toBe('integration')
    expect(gitlabPlugin.personalIntegrations).toHaveLength(1)
    expect(gitlabPlugin.publicRoutes?.[0]?.path).toBe('auth/gitlab/callback')
    expect(gitlabPlugin.thirdPartyAccounts?.[0]?.key).toBe('gitlab')
    expect(gitlabPlugin.paramControls?.map((item) => item.type)).toEqual([
      'gitlab_project',
      'gitlab_repository',
      'gitlab_repositories',
    ])
  })

  it('loads and saves project-level GitLab OAuth configuration', async () => {
    vi.mocked(pluginsApi.getProjectConfig).mockResolvedValue({
      project_id: 7,
      plugin_id: 'gitlab',
      config: {
        base_url: 'https://git.corp.io',
        client_id: 'app-7',
        client_secret: 'secret***',
        has_client_secret: true,
        redirect_uri: 'https://tn.corp.io/auth/gitlab/callback',
        scopes: 'api read_repository',
      },
      updated_at: null,
    })
    vi.mocked(pluginsApi.updateProjectConfig).mockResolvedValue({
      project_id: 7,
      plugin_id: 'gitlab',
      config: {
        base_url: 'https://git.corp.io',
        client_id: 'app-7-updated',
        client_secret: 'secret***',
        has_client_secret: true,
        redirect_uri: 'https://tn.corp.io/auth/gitlab/callback',
        scopes: 'api read_repository',
      },
      updated_at: null,
    })

    const onDirtyChange = vi.fn()
    renderWithProviders(<ProjectGitLabSettingsPanel projectId="7" onDirtyChange={onDirtyChange} />)

    const clientIdInput = await screen.findByDisplayValue('app-7')
    fireEvent.change(clientIdInput, { target: { value: 'app-7-updated' } })
    expect(screen.getByText('已选择 2 个 scopes，需与 GitLab OAuth 应用允许的 scopes 保持一致。')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: '保存 GitLab 配置' }))
    await waitFor(() => {
      expect(pluginsApi.updateProjectConfig).toHaveBeenCalledWith(
        '7',
        'gitlab',
        expect.objectContaining({
          client_id: 'app-7-updated',
          base_url: 'https://git.corp.io',
        }),
      )
    })
  })

  it('renders multiple project GitLab bindings in personal integrations card', async () => {
    vi.mocked(http.get).mockResolvedValue({
      data: {
        items: [
          {
            project_id: 1,
            project_name: '项目 Alpha',
            configured: true,
            bound: true,
            base_url: 'https://git-a.corp.io',
            gitlab_username: 'alice-a',
            gitlab_name: 'Alice A',
            scope: 'api',
          },
          {
            project_id: 2,
            project_name: '项目 Beta',
            configured: true,
            bound: false,
            base_url: 'https://git-b.corp.io',
          },
        ],
      },
    })

    renderWithProviders(<GitLabBindingsCard />)

    expect(await screen.findByText('项目 Alpha')).toBeInTheDocument()
    expect(screen.getByText('项目 Beta')).toBeInTheDocument()
    expect(screen.getByText('已绑定 1 / 2 个项目')).toBeInTheDocument()
    expect(screen.getByText('@alice-a')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '绑定 GitLab' })).toBeInTheDocument()
  })

  it('handles GitLab OAuth callback binding', async () => {
    sessionStorage.setItem('gitlab_oauth_state', 'state-ok')
    vi.mocked(http.post).mockResolvedValue({ data: { bound: true, project_id: 1 } })

    renderWithProviders(<GitLabCallbackPage />, '/auth/gitlab/callback?code=abc&state=state-ok')

    expect(await screen.findByText('GitLab 账号已绑定')).toBeInTheDocument()
    expect(http.post).toHaveBeenCalledWith('/api/auth/gitlab/bind/', {
      code: 'abc',
      state: 'state-ok',
    })
  })

  it('tests and saves project Access Token in GitLab settings', async () => {
    vi.mocked(pluginsApi.getProjectConfig).mockResolvedValue({
      project_id: 7,
      plugin_id: 'gitlab',
      config: {
        base_url: 'https://git.gem.io',
        client_id: '',
        client_secret: '',
        has_client_secret: false,
        access_token: '',
        has_access_token: false,
        redirect_uri: 'https://tn.corp.io/auth/gitlab/callback',
        scopes: 'read_api',
      },
      updated_at: null,
    })
    vi.mocked(http.post).mockResolvedValue({
      data: { ok: true, base_url: 'https://git.gem.io', repository_count: 8, username: 'bot' },
    })

    renderWithProviders(<ProjectGitLabSettingsPanel projectId="7" onDirtyChange={vi.fn()} />)

    const tokenInput = await screen.findByPlaceholderText(
      '输入 GitLab Personal / Group / Project Access Token（如 glpat-...）',
    )
    fireEvent.change(tokenInput, { target: { value: 'glpat-live-123' } })
    fireEvent.click(screen.getByRole('button', { name: '测试连接' }))

    expect(await screen.findByText('连接成功')).toBeInTheDocument()
    expect(http.post).toHaveBeenCalledWith('/api/gitlab/projects/7/test-token/', {
      base_url: 'https://git.gem.io',
      access_token: 'glpat-live-123',
    })
  })

  it('renders GitLab repository dropdown controls for project id, url, and multi-select urls', () => {
    vi.mocked(useProjectGitRepositories).mockReturnValue({
      data: {
        project_id: 7,
        configured: true,
        providers: [{ key: 'gitlab', label_zh: 'GitLab', label_en: 'GitLab', base_url: 'https://git.gem.io' }],
        repositories: [
          {
            id: 42,
            name: 'main',
            full_path: 'fir/main',
            repo_url: 'https://git.gem.io/fir/main.git',
            default_branch: 'develop',
            provider: 'gitlab',
          },
          {
            id: 43,
            name: 'art',
            full_path: 'fir/art',
            repo_url: 'https://git.gem.io/fir/art.git',
            default_branch: 'develop',
            provider: 'gitlab',
          },
        ],
      },
      isLoading: false,
      isFetching: false,
      isError: false,
      error: null,
      refetch: vi.fn(),
    } as unknown as ReturnType<typeof useProjectGitRepositories>)

    const onProjectIdChange = vi.fn()
    const { unmount } = renderWithProviders(
      <GitLabProjectIdInput projectId={7} value={99} onChange={onProjectIdChange} />,
    )
    expect(screen.getByText('#99')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('选择 GitLab 仓库'), { target: { value: '42' } })
    expect(onProjectIdChange).toHaveBeenCalledWith(42)
    unmount()

    const onRepoChange = vi.fn()
    const { unmount: unmountRepo } = renderWithProviders(
      <GitLabRepositoryUrlInput
        projectId={7}
        value="http://git.gem.io/fir/main"
        onChange={onRepoChange}
      />,
    )
    expect(screen.getByLabelText('选择 GitLab 仓库')).toHaveValue('https://git.gem.io/fir/main.git')
    fireEvent.change(screen.getByLabelText('选择 GitLab 仓库'), {
      target: { value: 'https://git.gem.io/fir/art.git' },
    })
    expect(onRepoChange).toHaveBeenCalledWith('https://git.gem.io/fir/art.git')
    unmountRepo()

    const onReposChange = vi.fn()
    renderWithProviders(
      <GitLabRepositoriesInput
        projectId={7}
        value={['https://git.gem.io/fir/main.git', 'https://git.gem.io/fir/art.git']}
        onChange={onReposChange}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: '移除 fir/main' }))
    expect(onReposChange).toHaveBeenCalledWith(['https://git.gem.io/fir/art.git'])
  })
})
