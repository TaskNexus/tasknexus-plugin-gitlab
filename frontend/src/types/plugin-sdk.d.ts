declare module '@tasknexus/plugin-sdk' {
  import type { AxiosInstance } from 'axios'
  import type { ComponentType } from 'react'
  import type { RouteObject } from 'react-router'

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
  export function formatDateTime(value?: string | null): string

  export const Alert: ComponentType<any>
  export const Avatar: ComponentType<any>
  export const Badge: ComponentType<any>
  export const Button: ComponentType<any>
  export const Checkbox: ComponentType<any>
  export const EmptyState: ComponentType<any>
  export const Field: ComponentType<any>
  export const FieldGroup: ComponentType<any>
  export const Input: ComponentType<any>
  export const Loading: ComponentType<any>
  export const Panel: ComponentType<any>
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
