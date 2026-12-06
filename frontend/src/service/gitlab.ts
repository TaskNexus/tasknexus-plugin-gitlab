import { http } from '@tasknexus/plugin-sdk'

export type GitLabProjectConfig = {
  base_url: string
  client_id: string
  client_secret?: string
  has_client_secret?: boolean
  access_token?: string
  has_access_token?: boolean
  redirect_uri: string
  scopes: string
  configured?: boolean
  clear_client_secret?: boolean
  clear_access_token?: boolean
}

export type GitLabTestTokenResult = {
  ok: boolean
  base_url: string
  repository_count: number
  username?: string
}

export type GitLabProjectBinding = {
  project_id: number
  project_name: string
  configured: boolean
  bound: boolean
  base_url?: string
  gitlab_user_id?: string
  gitlab_username?: string
  gitlab_name?: string
  gitlab_avatar_url?: string
  gitlab_web_url?: string
  scope?: string
  token_type?: string
  expires_at?: string | null
  last_refreshed_at?: string | null
  updated_at?: string | null
}

export const gitlabKeys = {
  all: ['plugin-gitlab'] as const,
  accounts: () => [...gitlabKeys.all, 'accounts'] as const,
  status: (projectId: number | null) =>
    [...gitlabKeys.all, 'status', projectId ?? 'none'] as const,
}

export const gitlabApi = {
  accounts: () =>
    http
      .get<{ items: GitLabProjectBinding[] }>('/api/auth/gitlab/accounts/')
      .then((response) => response.data.items ?? []),
  status: (projectId: number) =>
    http
      .get<GitLabProjectBinding>('/api/auth/gitlab/status/', {
        params: { project_id: projectId },
      })
      .then((response) => response.data),
  loginUrl: (projectId: number) =>
    http
      .get<{ authorize_url: string; state: string; project_id: number }>(
        '/api/auth/gitlab/login_url/',
        { params: { project_id: projectId } },
      )
      .then((response) => response.data),
  bind: (payload: { code: string; state: string }) =>
    http.post<GitLabProjectBinding>('/api/auth/gitlab/bind/', payload).then((response) => response.data),
  unbind: (projectId: number) =>
    http
      .post<{ message: string; project_id: number }>('/api/auth/gitlab/unbind/', {
        project_id: projectId,
      })
      .then((response) => response.data),
  testToken: (projectId: number | string, payload: { base_url?: string; access_token?: string }) =>
    http
      .post<GitLabTestTokenResult>(`/api/gitlab/projects/${projectId}/test-token/`, payload)
      .then((response) => response.data),
}
