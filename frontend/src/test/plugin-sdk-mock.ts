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
  if (options?.projectId !== undefined && options?.projectId !== null && options?.projectId !== '') {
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

export const useProjectGitRepositories = vi.fn(() => ({
  data: { project_id: 1, configured: false, providers: [], repositories: [] },
  isLoading: false,
  isFetching: false,
  isError: false,
  error: null,
  refetch: vi.fn(),
}))

export const useCurrentProjectId = vi.fn(() => null)

export function normalizeGitRepoUrlForMatch(url: string): string {
  return String(url || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '')
    .replace(/\.git$/i, '')
    .toLowerCase()
}

export function formatParamValueForTextInput(value: unknown): string {
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return JSON.stringify(value)
  return String(value)
}

export function formatDateTime(value?: string | null): string {
  return value || '-'
}

export const confirm = vi.fn().mockResolvedValue(true)
export const toast = { success: vi.fn(), error: vi.fn() }

export const Alert = ({ title, children }: any) =>
  React.createElement(
    'div',
    null,
    title ? React.createElement('strong', null, title) : null,
    children,
  )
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
  React.createElement(
    'div',
    null,
    React.createElement('span', null, label),
    action,
    children,
    hint ? React.createElement('span', null, hint) : null,
  )
export const FieldGroup = ({ title, description, action, children }: any) =>
  React.createElement(
    'section',
    null,
    React.createElement('h3', null, title),
    description ? React.createElement('p', null, description) : null,
    action,
    children,
  )
export const IconButton = ({ label, onClick, disabled }: any) =>
  React.createElement('button', { type: 'button', 'aria-label': label, onClick, disabled }, label)
export const Input = (props: any) => React.createElement('input', props)
export const Loading = () => React.createElement('div', null, 'Loading')
export const Panel = ({ children, className }: any) =>
  React.createElement('div', { className }, children)
export const SearchableSelect = ({
  value,
  options = [],
  multiple,
  placeholder,
  disabled,
  onChange,
  onSearchChange,
}: any) =>
  React.createElement(
    'div',
    { 'data-testid': 'searchable-select' },
    React.createElement('input', {
      'aria-label': 'search-repo',
      onChange: (event: any) => onSearchChange?.(event.target.value),
    }),
    React.createElement(
      'select',
      {
        'aria-label': placeholder || 'select',
        multiple: Boolean(multiple),
        disabled,
        value: multiple ? value ?? [] : value ?? '',
        onChange: (event: any) => {
          if (multiple) {
            const selected = Array.from(event.target.selectedOptions).map(
              (option: any) => option.value,
            )
            onChange?.(selected)
          } else {
            onChange?.(event.target.value || null)
          }
        },
      },
      !multiple ? React.createElement('option', { value: '' }, placeholder || '') : null,
      options.map((option: any) =>
        React.createElement(
          'option',
          { key: String(option.value), value: option.value },
          option.label,
        ),
      ),
    ),
  )
export const TemplateInput = ({ value, onChange, placeholder, disabled }: any) =>
  React.createElement('input', {
    value: value ?? '',
    placeholder,
    disabled,
    onChange: (event: any) => onChange?.(event.target.value),
  })
export const AuthStatus = ({ title, description }: any) =>
  React.createElement('div', null, title, description)
export const SettingsSection = ({ title, description, badge, actions, children }: any) =>
  React.createElement(
    'section',
    null,
    React.createElement('h3', null, title),
    badge,
    description ? React.createElement('p', null, description) : null,
    actions,
    children,
  )
export const SettingSwitch = ({ title, description, badge, checked, disabled, onChange }: any) =>
  React.createElement(
    'label',
    null,
    title,
    badge,
    description,
    React.createElement('input', {
      type: 'checkbox',
      role: 'switch',
      checked: Boolean(checked),
      disabled,
      onChange: (event: any) => onChange?.(event.target.checked),
    }),
  )
export const SecretField = ({
  label,
  value,
  masked,
  configured,
  disabled,
  hint,
  error,
  placeholder,
  clearLabel,
  onClear,
  onChange,
}: any) =>
  React.createElement(
    'div',
    null,
    React.createElement('span', null, label),
    Boolean(masked || configured)
      ? React.createElement('span', null, masked ? `已配置 · ${masked}` : '已配置')
      : null,
    Boolean(masked || configured) && onClear
      ? React.createElement(
          'button',
          { type: 'button', disabled, onClick: onClear },
          clearLabel || '清除',
        )
      : null,
    React.createElement('input', {
      type: 'password',
      value: value ?? '',
      disabled,
      placeholder,
      onChange: (event: any) => onChange?.(event.target.value),
    }),
    error ? React.createElement('span', null, error) : hint ? React.createElement('span', null, hint) : null,
  )
export const SaveBar = ({
  dirty,
  loading,
  label,
  resetLabel,
  onSave,
  onReset,
  disableWhenClean,
  extra,
}: any) =>
  React.createElement(
    'div',
    null,
    extra,
    onReset && dirty
      ? React.createElement(
          'button',
          { type: 'button', disabled: loading, onClick: onReset },
          resetLabel || '放弃更改',
        )
      : null,
    React.createElement(
      'button',
      { type: 'button', disabled: loading || (disableWhenClean && !dirty), onClick: onSave },
      label || '保存',
    ),
  )
export const ConnectionTestBar = ({
  title,
  description,
  badge,
  leading,
  actionLabel,
  loading,
  disabled,
  onTest,
  extraActions,
}: any) =>
  React.createElement(
    'div',
    null,
    leading,
    React.createElement('strong', null, title),
    badge,
    description ? React.createElement('p', null, description) : null,
    extraActions,
    onTest
      ? React.createElement(
          'button',
          { type: 'button', disabled: disabled || loading, onClick: onTest },
          actionLabel,
        )
      : null,
  )
export const SettingsQueryGuard = ({
  isLoading,
  isError,
  error,
  errorTitle,
  onRetry,
  children,
}: any) => {
  if (isLoading) return React.createElement(Loading)
  if (isError) {
    return React.createElement(
      'div',
      null,
      errorTitle,
      errorMessage(error),
      onRetry
        ? React.createElement('button', { type: 'button', onClick: onRetry }, '重试')
        : null,
    )
  }
  return React.createElement(React.Fragment, null, children)
}
