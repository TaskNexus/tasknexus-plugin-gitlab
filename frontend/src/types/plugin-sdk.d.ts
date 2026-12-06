declare module '@tasknexus/plugin-sdk' {
  import type { AxiosInstance } from 'axios'
  import type { ComponentType } from 'react'
  import type { RouteObject } from 'react-router'

  export type ParamValueType = 'string' | 'int' | 'float' | 'bool' | 'dict'

  export type WebhookVariableOption = {
    key: string
    label?: string
    group?: string
    description?: string
    [key: string]: unknown
  }

  export type ProjectGitProviderInfo = {
    key: string
    label_zh: string
    label_en: string
    base_url: string
  }

  export type ProjectGitRepository = {
    id: number | string
    name: string
    full_path: string
    repo_url: string
    web_url?: string
    default_branch?: string
    provider: string
  }

  export type ProjectGitRepositoriesResponse = {
    project_id: number
    configured: boolean
    providers: ProjectGitProviderInfo[]
    repositories: ProjectGitRepository[]
  }

  export type PluginLocaleResources = {
    zh: Record<string, Record<string, unknown>>
    en: Record<string, Record<string, unknown>>
  }

  export type PluginProjectSettingsSectionProps = {
    projectId: string
    onDirtyChange: (dirty: boolean) => void
  }

  export type PluginProjectSettingsSection = {
    key: string
    labelKey: string
    titleKey: string
    descriptionKey: string
    namespace?: string
    icon: string
    wide?: boolean
    component: ComponentType<PluginProjectSettingsSectionProps>
  }

  export type PluginSettingsExtension = {
    project?: PluginProjectSettingsSection[]
  }

  export type PluginPersonalIntegrationItem = {
    key: string
    component: ComponentType
  }

  export type PluginParamControlInputProps = {
    value: unknown
    onChange: (value: unknown) => void
    placeholder?: string
    projectId?: number | string | null
    variables?: WebhookVariableOption[]
    disabled?: boolean
  }

  export type PluginParamControlDefinition = {
    type: string
    labelKey: string
    namespace?: string
    supportedValueTypes: ParamValueType[]
    multiValue?: boolean
    inputComponent: ComponentType<PluginParamControlInputProps>
  }

  export type PluginThirdPartyAccountStatus = {
    bound: boolean
    configured?: boolean
  }

  export type PluginThirdPartyAccountProvider = {
    key: string
    labelKey: string
    namespace?: string
    icon?: string
    statusQueryKey: (projectId: number | null) => readonly unknown[]
    fetchBindingStatus: (projectId: number | null) => Promise<PluginThirdPartyAccountStatus>
    configurePath?: (projectId: number | null) => string
  }

  export type TaskNexusFrontendPlugin = {
    id: string
    version: string
    routes?: RouteObject[]
    publicRoutes?: RouteObject[]
    settings?: PluginSettingsExtension
    personalIntegrations?: PluginPersonalIntegrationItem[]
    paramControls?: PluginParamControlDefinition[]
    thirdPartyAccounts?: PluginThirdPartyAccountProvider[]
    locales?: PluginLocaleResources
  }

  export type PluginProjectConfigResponse<T = Record<string, unknown>> = {
    project_id: number
    plugin_id: string
    config: T
    updated_at: string | null
  }

  export function definePlugin(plugin: TaskNexusFrontendPlugin): TaskNexusFrontendPlugin
  export const http: AxiosInstance
  export function errorMessage(error: unknown, fallback?: string): string
  export function buildPluginConfigPath(
    pluginId: string,
    options?: {
      scope?: 'general' | 'project'
      section?: string
      projectId?: number | string | null
    },
  ): string
  export const pluginKeys: {
    projectConfig: (projectId: number | string, pluginId: string) => readonly unknown[]
  }
  export const pluginsApi: {
    getProjectConfig: <T = Record<string, unknown>>(
      projectId: number | string,
      pluginId: string,
    ) => Promise<PluginProjectConfigResponse<T>>
    updateProjectConfig: <T = Record<string, unknown>>(
      projectId: number | string,
      pluginId: string,
      config: T,
    ) => Promise<PluginProjectConfigResponse<T>>
  }
  export function useProjectGitRepositories(
    projectId: number | string | null | undefined,
    search?: string,
  ): {
    data?: ProjectGitRepositoriesResponse
    isLoading: boolean
    isFetching: boolean
    isError: boolean
    error: unknown
    refetch: () => unknown
  }
  export function useCurrentProjectId(): string | null
  export function normalizeGitRepoUrlForMatch(url: string): string
  export function formatParamValueForTextInput(value: unknown, spec?: unknown): string
  export function formatDateTime(value?: string | null): string

  export const Alert: ComponentType<any>
  export const Avatar: ComponentType<any>
  export const Badge: ComponentType<any>
  export const Button: ComponentType<any>
  export const Checkbox: ComponentType<any>
  export const EmptyState: ComponentType<any>
  export const Field: ComponentType<any>
  export const FieldGroup: ComponentType<any>
  export const IconButton: ComponentType<any>
  export const Input: ComponentType<any>
  export const Loading: ComponentType<any>
  export const Panel: ComponentType<any>
  export const SearchableSelect: ComponentType<any>
  export const TemplateInput: ComponentType<any>
  export const AuthStatus: ComponentType<{
    tone: 'loading' | 'error' | 'success'
    title: string
    description?: string
    action?: { label: string; to: string }
  }>
  export function confirm(options: {
    title: string
    description?: string
    confirmText?: string
  }): Promise<boolean>
  export const toast: {
    success: (title: string, description?: string) => void
    error: (title: string, description?: string) => void
  }
}
