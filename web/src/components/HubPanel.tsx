import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  ArrowUpCircle,
  Download,
  FileCode2,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react'
import { Card } from '@astryxdesign/core/Card'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { Text } from '@astryxdesign/core/Text'
import { Button } from '@astryxdesign/core/Button'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Switch } from '@astryxdesign/core/Switch'
import { Tab, TabList } from '@astryxdesign/core/TabList'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { TextInput } from '@astryxdesign/core/TextInput'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Dialog, DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer, DrawerHeader } from '@astryxdesign/core/Drawer'
import { Layout, LayoutContent } from '@astryxdesign/core/Layout'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Code } from '@astryxdesign/core/Code'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Center } from '@astryxdesign/core/Center'
import { Icon } from '@astryxdesign/core/Icon'

import { ApiError, api } from '../api'
import type { HubItem, SimulationStatus } from '../types'

interface Props {
  onDataChanged: () => void
}

const TYPE_LABELS: Record<string, string> = {
  all: '全部规则',
  collections: 'Collections 套件',
  scenarios: 'Scenarios 场景',
  parsers: 'Parsers 解析器',
  postoverflows: 'Postoverflows',
  'appsec-configs': 'AppSec 配置',
  'appsec-rules': 'AppSec 规则',
  contexts: 'Contexts',
}

export function HubPanel({ onDataChanged }: Props) {
  const [items, setItems] = useState<HubItem[]>([])
  const [itemTypes, setItemTypes] = useState<string[]>([])
  const [countsByType, setCountsByType] = useState<Record<string, number>>({})
  const [installedByType, setInstalledByType] = useState<Record<string, number>>({})
  const [simStatus, setSimStatus] = useState<SimulationStatus | null>(null)

  const [selectedType, setSelectedType] = useState('all')
  const [installedOnly, setInstalledOnly] = useState(false)
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(false)
  const [hubActionBusy, setHubActionBusy] = useState<'update' | 'upgrade' | null>(null)
  const [reloadNotice, setReloadNotice] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  // Force remove confirmation dialog
  const [forceRemoveTarget, setForceRemoveTarget] = useState<{
    item: HubItem
    message: string
  } | null>(null)
  const [forcingRemove, setForcingRemove] = useState(false)

  // YAML Inspector Drawer
  const [inspectData, setInspectData] = useState<{
    item: HubItem
    content: string
    simulated: boolean
  } | null>(null)

  const loadHub = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const [hubRes, simRes] = await Promise.all([
        api.listHubItems({
          type: selectedType,
          installed: installedOnly,
          search: search.trim(),
        }),
        api.getSimulation(),
      ])
      setItems(hubRes.items)
      setItemTypes(hubRes.item_types)
      setCountsByType(hubRes.counts_by_type)
      setInstalledByType(hubRes.installed_by_type)
      setSimStatus(simRes)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载 Hub 目录失败')
    } finally {
      setLoading(false)
    }
  }, [selectedType, installedOnly, search])

  useEffect(() => {
    void loadHub()
  }, [loadHub])

  const handleUpdateIndex = async () => {
    setHubActionBusy('update')
    setErrorMsg(null)
    try {
      await api.updateHubIndex()
      await loadHub()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '拉取远程 Hub 索引失败')
    } finally {
      setHubActionBusy(null)
    }
  }

  const handleUpgradeAll = async () => {
    setHubActionBusy('upgrade')
    setErrorMsg(null)
    try {
      const res = await api.upgradeHubAll()
      if (res.reload_needed) setReloadNotice(true)
      await loadHub()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '升级 Hub 规则失败')
    } finally {
      setHubActionBusy(null)
    }
  }

  const handleInstall = useCallback(
    async (it: HubItem) => {
      setErrorMsg(null)
      try {
        const res = await api.installHubItem({ type: it.type, name: it.name })
        if (res.reload_needed) setReloadNotice(true)
        await loadHub()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : `安装 ${it.name} 失败`)
      }
    },
    [loadHub, onDataChanged],
  )

  const handleRemove = useCallback(
    async (it: HubItem, force = false) => {
      setErrorMsg(null)
      try {
        const res = await api.removeHubItem({ type: it.type, name: it.name, force })
        if (res.reload_needed) setReloadNotice(true)
        await loadHub()
        onDataChanged()
      } catch (err) {
        if (err instanceof ApiError && err.status === 409 && !force) {
          setForceRemoveTarget({ item: it, message: err.message })
        } else {
          setErrorMsg(err instanceof Error ? err.message : `移除 ${it.name} 失败`)
        }
      }
    },
    [loadHub, onDataChanged],
  )

  const handleConfirmForceRemove = async () => {
    if (!forceRemoveTarget) return
    setForcingRemove(true)
    try {
      await handleRemove(forceRemoveTarget.item, true)
      setForceRemoveTarget(null)
    } finally {
      setForcingRemove(false)
    }
  }

  const handleToggleGlobalSim = async (checked: boolean) => {
    setErrorMsg(null)
    try {
      await api.updateSimulation({ global: checked })
      setReloadNotice(true)
      await loadHub()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '切换全局仿真模式失败')
    }
  }

  const handleToggleScenarioSim = useCallback(
    async (it: HubItem, checked: boolean) => {
      setErrorMsg(null)
      try {
        await api.updateSimulation({ scenario: it.name, enabled: checked })
        setReloadNotice(true)
        await loadHub()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '切换场景仿真状态失败')
      }
    },
    [loadHub, onDataChanged],
  )

  const handleInspect = useCallback(async (it: HubItem) => {
    setErrorMsg(null)
    try {
      const res = await api.inspectHubItem(it.type, it.name)
      setInspectData({
        item: it,
        content: res.content,
        simulated: res.simulated,
      })
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '读取规则内容失败')
    }
  }, [])

  const totalCatalogCount = Object.values(countsByType).reduce((acc, n) => acc + n, 0)
  const totalInstalledCount = Object.values(installedByType).reduce((acc, n) => acc + n, 0)

  const hubColumns = useMemo<TableColumn<HubItem>[]>(
    () => [
      {
        key: 'type',
        header: '类别',
        width: { type: 'pixel', value: 130 },
        renderCell: (it) => <Badge variant="neutral" label={it.type} />,
      },
      {
        key: 'name',
        header: '规则名称与描述',
        renderCell: (it) => (
          <VStack gap={0.5}>
            <Code>{it.name}</Code>
            {it.description && (
              <Text type="supporting" color="secondary" maxLines={1}>
                {it.description}
              </Text>
            )}
          </VStack>
        ),
      },
      {
        key: 'version',
        header: '版本',
        width: { type: 'pixel', value: 130 },
        renderCell: (it) => (
          <HStack gap={1} vAlign="center" wrap="wrap">
            <Text type="code">{it.local_version || it.version || '-'}</Text>
            {it.installed && !it.up_to_date && !it.local && it.version && (
              <Badge variant="warning" label={`→ ${it.version}`} />
            )}
          </HStack>
        ),
      },
      {
        key: 'status',
        header: '状态',
        width: { type: 'pixel', value: 170 },
        renderCell: (it) => (
          <HStack gap={1} wrap="wrap" vAlign="center">
            <Badge
              variant={it.installed ? 'success' : 'neutral'}
              label={it.installed ? '已启用' : '未安装'}
            />
            {it.tainted && <Badge variant="warning" label="Tainted" />}
            {it.local && <Badge variant="info" label="本地自定义" />}
          </HStack>
        ),
      },
      {
        key: 'simulation',
        header: '仿真 (Simulation)',
        width: { type: 'pixel', value: 140 },
        renderCell: (it) =>
          it.type === 'scenarios' && it.installed ? (
            <Switch
              size="sm"
              label={`${it.name} 仿真开关`}
              isLabelHidden
              value={it.simulated}
              changeAction={(checked) => handleToggleScenarioSim(it, checked)}
            />
          ) : (
            <Text type="supporting" color="secondary">
              -
            </Text>
          ),
      },
      {
        key: 'actions',
        header: '操作',
        align: 'end',
        width: { type: 'pixel', value: 190 },
        renderCell: (it) => (
          <HStack gap={1.5} justify="end" vAlign="center">
            <Button
              size="sm"
              variant="secondary"
              icon={<Icon icon={FileCode2} size="xsm" />}
              label="源码"
              clickAction={() => handleInspect(it)}
            />
            {it.installed ? (
              !it.local && (
                <Button
                  size="sm"
                  variant="destructive"
                  icon={<Icon icon={Trash2} size="xsm" />}
                  label="禁用"
                  clickAction={() => handleRemove(it)}
                />
              )
            ) : (
              <Button
                size="sm"
                variant="primary"
                icon={<Icon icon={Download} size="xsm" />}
                label="安装"
                clickAction={() => handleInstall(it)}
              />
            )}
          </HStack>
        ),
      },
    ],
    [handleInspect, handleInstall, handleRemove, handleToggleScenarioSim],
  )

  return (
    <VStack gap={5}>
      {/* Global Simulation + Index Sync Card */}
      <Card padding={4}>
        <HStack justify="between" vAlign="center" wrap="wrap" gap={4}>
          <HStack gap={4} vAlign="center" wrap="wrap">
            <Switch
              label="全局仿真模式 (Global Simulation)"
              description="开启后命中场景仅记录告警，不下发真实阻断"
              value={simStatus?.simulation ?? false}
              changeAction={(checked) => handleToggleGlobalSim(checked)}
            />
            {simStatus && simStatus.exclusions.length > 0 && (
              <Badge
                variant="info"
                label={`单场景例外规则: ${simStatus.exclusions.length} 项`}
              />
            )}
          </HStack>

          <HStack gap={2} vAlign="center" wrap="wrap">
            <Button
              variant="secondary"
              icon={<Icon icon={RefreshCw} size="sm" />}
              label="同步远程索引 (hub update)"
              isLoading={hubActionBusy === 'update'}
              isDisabled={hubActionBusy !== null && hubActionBusy !== 'update'}
              onClick={() => void handleUpdateIndex()}
            />
            <Button
              variant="primary"
              icon={<Icon icon={ArrowUpCircle} size="sm" />}
              label="全量升级已安装项 (hub upgrade)"
              isLoading={hubActionBusy === 'upgrade'}
              isDisabled={hubActionBusy !== null && hubActionBusy !== 'upgrade'}
              onClick={() => void handleUpgradeAll()}
            />
          </HStack>
        </HStack>
      </Card>

      {reloadNotice && (
        <Banner
          status="info"
          title="配置已写入磁盘"
          description="规则启停或仿真配置已更新，建议在服务器上执行 systemctl reload crowdsec 使引擎加载最新变更。"
          isDismissable
          onDismiss={() => setReloadNotice(false)}
          collapsible={false}
        />
      )}

      {errorMsg && (
        <Banner
          status="error"
          title="Hub 操作异常"
          description={errorMsg}
          isDismissable
          onDismiss={() => setErrorMsg(null)}
          collapsible={false}
        />
      )}

      {/* Category Tabs */}
      <TabList
        value={selectedType}
        onChange={(v) => setSelectedType(v)}
        hasDivider
      >
        {['all', ...itemTypes].map((t) => {
          const count = t === 'all' ? totalCatalogCount : (countsByType[t] ?? 0)
          const inst = t === 'all' ? totalInstalledCount : (installedByType[t] ?? 0)
          return (
            <Tab
              key={t}
              value={t}
              label={TYPE_LABELS[t] ?? t}
              endContent={<Badge variant="neutral" label={`${inst}/${count}`} />}
            />
          )
        })}
      </TabList>

      {/* Search & Filter Bar */}
      <Card padding={4}>
        <HStack gap={4} vAlign="center" wrap="wrap">
          <TextInput
            type="search"
            label="搜索 Hub 规则"
            isLabelHidden
            value={search}
            onChange={(v) => setSearch(v)}
            placeholder="搜索规则名称或描述 (如 ssh-bf, nginx, iptables, geoip, crs)..."
            startIcon={<Icon icon={Search} size="sm" />}
            width={380}
          />

          <CheckboxInput
            label="仅显示已启用规则"
            value={installedOnly}
            onChange={(checked) => setInstalledOnly(checked)}
          />
        </HStack>
      </Card>

      {/* Hub Items Table */}
      <Card padding={0}>
        {loading && items.length === 0 ? (
          <Center minHeight={220}>
            <Spinner label="正在加载 Hub 规则目录..." />
          </Center>
        ) : (
          <Table
            data={items.slice(0, 250)}
            columns={hubColumns}
            idKey={(it) => `${it.type}:${it.name}`}
            hasHover
            emptyState={
              <EmptyState
                title={
                  totalCatalogCount === 0
                    ? '本地 Hub 索引尚未同步'
                    : '未找到匹配的 Hub 规则'
                }
                description={
                  totalCatalogCount === 0
                    ? '请点击右上方「同步远程索引 (hub update)」从官方仓库获取最新规则目录。'
                    : '请尝试更换关键字或切换上方分类标签。'
                }
                isCompact
              />
            }
          />
        )}
      </Card>

      {/* Force Remove Confirmation Dialog */}
      <Dialog
        isOpen={forceRemoveTarget !== null}
        onOpenChange={(open) => {
          if (!open) setForceRemoveTarget(null)
        }}
        width={440}
        padding={5}
      >
        <VStack gap={4}>
          <DialogHeader
            title="规则被已安装的套件引用"
            subtitle={forceRemoveTarget?.message}
            onOpenChange={(open) => {
              if (!open) setForceRemoveTarget(null)
            }}
          />
          <Text type="supporting" color="secondary">
            强制禁用此子规则会使所属套件标记为不完整状态，确认继续强制移除吗？
          </Text>
          <HStack justify="end" gap={2}>
            <Button
              variant="secondary"
              label="取消"
              onClick={() => setForceRemoveTarget(null)}
            />
            <Button
              variant="destructive"
              label="强制移除 (--force)"
              isLoading={forcingRemove}
              onClick={() => void handleConfirmForceRemove()}
            />
          </HStack>
        </VStack>
      </Dialog>

      {/* YAML Source Inspector Drawer */}
      <Drawer
        isOpen={inspectData !== null}
        onOpenChange={(open) => {
          if (!open) setInspectData(null)
        }}
        label={inspectData ? inspectData.item.name : 'YAML 规则源码'}
        width={620}
      >
        <Layout
          header={
            <DrawerHeader
              title={inspectData?.item.name ?? 'YAML 源码'}
              subtitle={
                inspectData
                  ? `${inspectData.item.type} · 版本 ${
                      inspectData.item.local_version || inspectData.item.version || '-'
                    }`
                  : undefined
              }
              hasDivider
              onOpenChange={(open) => {
                if (!open) setInspectData(null)
              }}
            />
          }
          content={
            <LayoutContent padding={5}>
              {inspectData && (
                <VStack gap={4}>
                  {inspectData.item.description && (
                    <Text color="secondary">{inspectData.item.description}</Text>
                  )}

                  <MetadataList columns={2}>
                    <MetadataListItem label="安装状态">
                      <Badge
                        variant={inspectData.item.installed ? 'success' : 'neutral'}
                        label={inspectData.item.installed ? '已安装启用' : '未安装'}
                      />
                    </MetadataListItem>
                    {inspectData.item.local_path && (
                      <MetadataListItem label="本地文件路径">
                        <Code>{inspectData.item.local_path}</Code>
                      </MetadataListItem>
                    )}
                  </MetadataList>

                  <CodeBlock
                    language="yaml"
                    title={inspectData.item.name}
                    hasLineNumbers
                    width="100%"
                    code={
                      inspectData.content ||
                      '# 该条目尚未下载至本地磁盘，点击安装后即可检视完整 YAML 内容'
                    }
                  />
                </VStack>
              )}
            </LayoutContent>
          }
        />
      </Drawer>
    </VStack>
  )
}
