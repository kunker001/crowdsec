import { useCallback, useEffect, useState } from 'react'
import {
  Globe,
  LayoutDashboard,
  Layers,
  ListChecks,
  Lock,
  LogOut,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import { Theme } from '@astryxdesign/core/theme'
import { AppShell } from '@astryxdesign/core/AppShell'
import { SideNav, SideNavHeading, SideNavItem, SideNavSection } from '@astryxdesign/core/SideNav'
import { Layout, LayoutContent, LayoutHeader } from '@astryxdesign/core/Layout'
import { Card } from '@astryxdesign/core/Card'
import { Center } from '@astryxdesign/core/Center'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { Heading } from '@astryxdesign/core/Heading'
import { Text } from '@astryxdesign/core/Text'
import { Button } from '@astryxdesign/core/Button'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { FormLayout } from '@astryxdesign/core/FormLayout'
import { TextInput } from '@astryxdesign/core/TextInput'
import { SegmentedControl, SegmentedControlItem } from '@astryxdesign/core/SegmentedControl'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { Icon } from '@astryxdesign/core/Icon'
import { Divider } from '@astryxdesign/core/Divider'

import { defaultThemeSlug, themes } from './astryx-themes'
import { ApiError, api, getSavedToken, saveToken } from './api'
import type { OverviewResponse } from './types'
import { OverviewPanel } from './components/OverviewPanel'
import { SecurityPanel } from './components/SecurityPanel'
import { NodesPanel } from './components/NodesPanel'
import { HubPanel } from './components/HubPanel'
import { AllowlistConfigPanel } from './components/AllowlistConfigPanel'
import { GeoFirewallPanel } from './components/GeoFirewallPanel'

export type NavTab = 'overview' | 'security' | 'nodes' | 'hub' | 'geofw' | 'allowlists'
type ColorMode = 'dark' | 'light' | 'system'

const MODE_STORAGE_KEY = 'crowdsec_ui_color_mode'

const NAV_TITLES: Record<NavTab, { title: string; subtitle: string }> = {
  overview: {
    title: '概览大盘',
    subtitle: '实时监控 CrowdSec 引擎健康状态、24 小时告警趋势与活跃处置分布',
  },
  security: {
    title: '告警与封禁决策',
    subtitle: '查询和解除活跃封禁（Decisions）、手动下发拦截策略及检视安全告警详情',
  },
  nodes: {
    title: '节点与处置器管理',
    subtitle: '签发防火墙/OpenResty Bouncer API 密钥，审核与监控 Log Processor 检测节点',
  },
  hub: {
    title: 'Hub 规则市场与仿真',
    subtitle: '同步官方规则索引、启停解析器与检测场景、检视 YAML 源码及切换 Simulation 仿真模式',
  },
  geofw: {
    title: '境外 IP 防护',
    subtitle: '内核级 nftables 仅放行中国大陆入站 IPv4，内置白名单管理、实时拦截统计与定时更新',
  },
  allowlists: {
    title: '白名单与采集配置',
    subtitle: '管理全局受信任 IP/CIDR 白名单组、实时校验放行状态并查看日志采集源配置',
  },
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview')
  const [colorMode, setColorMode] = useState<ColorMode>(() => {
    const saved = localStorage.getItem(MODE_STORAGE_KEY)
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved
    return 'dark'
  })

  const [authRequired, setAuthRequired] = useState(false)
  const [authenticated, setAuthenticated] = useState(true)
  const [tokenInput, setTokenInput] = useState(getSavedToken())
  const [authError, setAuthError] = useState<string | null>(null)
  const [loggingIn, setLoggingIn] = useState(false)

  const [overview, setOverview] = useState<OverviewResponse | null>(null)
  const [overviewLoading, setOverviewLoading] = useState(true)
  const [globalError, setGlobalError] = useState<string | null>(null)

  const handleModeChange = (val: string) => {
    const next = val as ColorMode
    setColorMode(next)
    localStorage.setItem(MODE_STORAGE_KEY, next)
  }

  const fetchOverview = useCallback(async () => {
    setOverviewLoading(true)
    setGlobalError(null)
    try {
      const auth = await api.checkAuth()
      setAuthRequired(auth.auth_required)
      setAuthenticated(auth.authenticated)
      if (auth.auth_required && !auth.authenticated) {
        setOverviewLoading(false)
        return
      }
      const ov = await api.getOverview()
      setOverview(ov)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthRequired(true)
        setAuthenticated(false)
      } else {
        setGlobalError(err instanceof Error ? err.message : '无法连接至 crowdsec-ui 管理服务')
      }
    } finally {
      setOverviewLoading(false)
    }
  }, [])

  useEffect(() => {
    void fetchOverview()
    const timer = window.setInterval(() => {
      void fetchOverview()
    }, 30000)
    return () => window.clearInterval(timer)
  }, [fetchOverview])

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setAuthError(null)
    setLoggingIn(true)
    saveToken(tokenInput)
    try {
      const res = await api.checkAuth()
      if (!res.authenticated) {
        setAuthError('管理员访问令牌无效，请核对启动参数 --token 或 /etc/crowdsec/crowdsec-ui.env')
        return
      }
      setAuthenticated(true)
      await fetchOverview()
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : '认证请求失败')
    } finally {
      setLoggingIn(false)
    }
  }

  if (authRequired && !authenticated) {
    return (
      <Theme theme={themes[defaultThemeSlug]} mode={colorMode}>
        <AppShell contentPadding={0}>
          <Center height="100dvh" padding={4}>
            <Card width="100%" maxWidth={420} elevation="med" padding={6}>
              <VStack gap={5}>
                <HStack gap={3} vAlign="center">
                  <Icon icon={Lock} color="accent" size="lg" />
                  <VStack gap={0.5}>
                    <Heading level={2}>CrowdSec 管理控制台</Heading>
                    <Text type="supporting" color="secondary">
                      请输入管理员 Bearer Token 以解锁本地安全引擎控制面
                    </Text>
                  </VStack>
                </HStack>

                <Divider />

                <form onSubmit={(e) => void handleLogin(e)}>
                  <VStack gap={4}>
                    <FormLayout>
                      <TextInput
                        type="password"
                        label="管理员访问令牌 (Admin Token)"
                        value={tokenInput}
                        onChange={(v) => setTokenInput(v)}
                        placeholder="粘贴 CROWDSEC_UI_TOKEN..."
                        isRequired
                        status={authError ? { type: 'error', message: authError } : undefined}
                        width="100%"
                      />
                    </FormLayout>

                    <Button
                      type="submit"
                      variant="primary"
                      label="解锁控制台"
                      isLoading={loggingIn}
                      width="100%"
                    />
                  </VStack>
                </form>

                <HStack justify="between" vAlign="center">
                  <Text type="supporting" color="secondary">
                    界面外观
                  </Text>
                  <SegmentedControl
                    size="sm"
                    label="切换外观模式"
                    value={colorMode}
                    onChange={handleModeChange}
                  >
                    <SegmentedControlItem value="dark" label="深色" />
                    <SegmentedControlItem value="light" label="浅色" />
                    <SegmentedControlItem value="system" label="跟随系统" />
                  </SegmentedControl>
                </HStack>
              </VStack>
            </Card>
          </Center>
        </AppShell>
      </Theme>
    )
  }

  const headerMeta = NAV_TITLES[activeTab]

  return (
    <Theme theme={themes[defaultThemeSlug]} mode={colorMode}>
      <AppShell
        contentPadding={0}
        variant="elevated"
        sideNav={
          <SideNav
            collapsible={{ hasButton: true, buttonLabel: '折叠侧边导航' }}
            resizable={{ defaultWidth: 256, minWidth: 210, maxWidth: 320, autoSaveId: 'crowdsec-sidenav' }}
            header={
              <SideNavHeading
                heading="CrowdSec"
                subheading={overview ? `Engine ${overview.engine.version}` : 'Security Console'}
                icon={<Icon icon={Shield} color="accent" size="md" />}
              />
            }
            footer={
              <VStack gap={3} padding={2}>
                {overview && (
                  <HStack gap={2} vAlign="center">
                    <StatusDot
                      variant={overview.engine.lapi_online ? 'success' : 'warning'}
                      isPulsing={overview.engine.lapi_online}
                      label={overview.engine.lapi_online ? 'LAPI 在线' : '直连数据库模式'}
                    />
                    <Text type="supporting" color="secondary" maxLines={1}>
                      {overview.engine.lapi_online ? 'LAPI 在线运行中' : '直连数据库模式'}
                    </Text>
                  </HStack>
                )}

                <SegmentedControl
                  size="sm"
                  layout="fill"
                  label="切换颜色主题"
                  value={colorMode}
                  onChange={handleModeChange}
                >
                  <SegmentedControlItem value="dark" label="深色" />
                  <SegmentedControlItem value="light" label="浅色" />
                  <SegmentedControlItem value="system" label="自动" />
                </SegmentedControl>

                {authRequired && (
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<Icon icon={LogOut} size="sm" />}
                    label="退出令牌会话"
                    width="100%"
                    onClick={() => {
                      saveToken('')
                      setAuthenticated(false)
                    }}
                  />
                )}
              </VStack>
            }
          >
            <SideNavSection title="安全态势与响应">
              <SideNavItem
                label="概览大盘"
                icon={LayoutDashboard}
                isSelected={activeTab === 'overview'}
                onClick={() => setActiveTab('overview')}
              />
              <SideNavItem
                label="告警与封禁"
                icon={ShieldAlert}
                isSelected={activeTab === 'security'}
                onClick={() => setActiveTab('security')}
                endContent={
                  overview && overview.kpis.active_decisions > 0 ? (
                    <Badge
                      variant="error"
                      label={overview.kpis.active_decisions.toLocaleString()}
                    />
                  ) : undefined
                }
              />
            </SideNavSection>

            <SideNavSection title="架构与防护策略">
              <SideNavItem
                label="节点与处置器"
                icon={Server}
                isSelected={activeTab === 'nodes'}
                onClick={() => setActiveTab('nodes')}
                endContent={
                  overview ? (
                    <Badge variant="neutral" label={`${overview.kpis.bouncers_active}`} />
                  ) : undefined
                }
              />
              <SideNavItem
                label="Hub 规则与仿真"
                icon={Layers}
                isSelected={activeTab === 'hub'}
                onClick={() => setActiveTab('hub')}
                endContent={
                  overview && overview.kpis.hub_upgrades > 0 ? (
                    <Badge variant="warning" label={`${overview.kpis.hub_upgrades} 可升级`} />
                  ) : undefined
                }
              />
              <SideNavItem
                label="境外 IP 防护"
                icon={Globe}
                isSelected={activeTab === 'geofw'}
                onClick={() => setActiveTab('geofw')}
                endContent={
                  overview?.geo_firewall ? (
                    <Badge
                      variant={overview.geo_firewall.active ? 'success' : 'neutral'}
                      label={overview.geo_firewall.active ? '已开启' : '未开启'}
                    />
                  ) : undefined
                }
              />
              <SideNavItem
                label="白名单与采集"
                icon={ListChecks}
                isSelected={activeTab === 'allowlists'}
                onClick={() => setActiveTab('allowlists')}
              />
            </SideNavSection>
          </SideNav>
        }
      >
        <Layout
          height="fill"
          header={
            <LayoutHeader hasDivider padding={4}>
              <HStack justify="between" vAlign="center" gap={3} wrap="wrap">
                <VStack gap={0.5}>
                  <Heading level={2}>{headerMeta.title}</Heading>
                  <Text type="supporting" color="secondary">
                    {headerMeta.subtitle}
                  </Text>
                </VStack>

                <HStack gap={2} vAlign="center">
                  {overview?.engine.global_simulation && (
                    <Badge variant="warning" label="全局仿真模式已启用" />
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Icon icon={RefreshCw} size="sm" />}
                    label="刷新数据"
                    isLoading={overviewLoading}
                    onClick={() => void fetchOverview()}
                  />
                </HStack>
              </HStack>
            </LayoutHeader>
          }
          content={
            <LayoutContent padding={6}>
              <VStack gap={5}>
                {globalError && (
                  <Banner
                    status="error"
                    title="连接后端管理接口异常"
                    description={globalError}
                    collapsible={false}
                  />
                )}

                {activeTab === 'overview' && (
                  <OverviewPanel
                    data={overview}
                    loading={overviewLoading}
                    onNavigate={(t) => setActiveTab(t)}
                  />
                )}
                {activeTab === 'security' && (
                  <SecurityPanel onDataChanged={() => void fetchOverview()} />
                )}
                {activeTab === 'nodes' && (
                  <NodesPanel onDataChanged={() => void fetchOverview()} />
                )}
                {activeTab === 'hub' && (
                  <HubPanel onDataChanged={() => void fetchOverview()} />
                )}
                {activeTab === 'geofw' && (
                  <GeoFirewallPanel onDataChanged={() => void fetchOverview()} />
                )}
                {activeTab === 'allowlists' && (
                  <AllowlistConfigPanel onDataChanged={() => void fetchOverview()} />
                )}
              </VStack>
            </LayoutContent>
          }
        />
      </AppShell>
    </Theme>
  )
}
