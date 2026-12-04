export const allGitlabScopes = [
  'api',
  'read_api',
  'read_user',
  'create_runner',
  'manage_runner',
  'k8s_proxy',
  'read_repository',
  'write_repository',
  'read_virtual_registry',
  'write_virtual_registry',
  'read_observability',
  'write_observability',
  'ai_features',
  'sudo',
  'admin_mode',
  'read_service_ping',
  'openid',
  'profile',
  'email',
]

export const DEFAULT_GITLAB_SCOPES = allGitlabScopes.join(' ')

export function normalizeGitlabScopes(value: string): string[] {
  const selected = new Set(value.split(/\s+/).filter(Boolean))
  return allGitlabScopes.filter((scope) => selected.has(scope))
}
