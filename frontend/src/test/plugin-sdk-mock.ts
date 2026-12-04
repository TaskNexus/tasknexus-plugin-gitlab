import React from 'react'

export function definePlugin<T>(plugin: T): T {
  return plugin
}

export const http = {
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  put: vi.fn(),
  delete: vi.fn(),
}

export function errorMessage(error: unknown, fallback = '操作失败'): string {
  if (error instanceof Error && error.message) return error.message
  return fallback
}

export function buildPluginConfigPath(
  pluginId: string,
  options?: { scope?: 'general' | 'project'; section?: string; projectId?: number | string | null },
) {
  const params = new URLSearchParams()
  if (options?.scope) params.set('scope', options.scope)
  if (options?.section) params.set('section', options.section)
  if (options?.projectId !== undefined && options?.projectId !== null && options.projectId !== '') {
    params.set('projectId', String(options.projectId))
  }
  const query = params.toString()
  return query ? `/plugins/${pluginId}/config?${query}` : `/plugins/${pluginId}/config`
}

export const pluginKeys = {
  projectConfig: (projectId: number | string, pluginId: string) =>
    ['platform-plugins', 'project-config', String(projectId), pluginId] as const,
}

export const pluginsApi = {
  getProjectConfig: vi.fn(),
  updateProjectConfig: vi.fn(),
}

export function formatDateTime(value?: string | null): string {
  return value || '-'
}

export const confirm = vi.fn().mockResolvedValue(true)
export const toast = { success: vi.fn(), error: vi.fn() }

export const Alert = ({ title, children }: any) => React.createElement('div', null, title, children)
export const Avatar = ({ name }: any) => React.createElement('span', null, name)
export const Badge = ({ children }: any) => React.createElement('span', null, children)
export const Button = ({ children, onClick, disabled, type = 'button' }: any) =>
  React.createElement('button', { type, onClick, disabled }, children)
export const Checkbox = ({ checked, onChange }: any) =>
  React.createElement('input', {
    type: 'checkbox',
    checked: Boolean(checked),
    onChange: (event: any) => onChange?.(event.target.checked),
  })
export const EmptyState = ({ title, description, action }: any) =>
  React.createElement('div', null, title, description, action)
export const Field = ({ label, hint, action, children }: any) =>
  React.createElement('label', null, label, action, children, hint)
export const FieldGroup = ({ title, description, action, children }: any) =>
  React.createElement(
    'section',
    null,
    React.createElement('h3', null, title),
    description ? React.createElement('p', null, description) : null,
    action,
    children,
  )
export const Input = (props: any) => React.createElement('input', props)
export const Loading = () => React.createElement('div', null, 'Loading')
export const Panel = ({ children, className }: any) =>
  React.createElement('div', { className }, children)
export const AuthStatus = ({ title, description }: any) =>
  React.createElement('div', null, title, description)
