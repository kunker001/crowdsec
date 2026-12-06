import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Ban,
  Eye,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react'
import { AlertDialog } from '@astryxdesign/core/AlertDialog'
import { Card } from '@astryxdesign/core/Card'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { Heading } from '@astryxdesign/core/Heading'
import { Text } from '@astryxdesign/core/Text'
import { Button } from '@astryxdesign/core/Button'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Tab, TabList } from '@astryxdesign/core/TabList'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { TextInput } from '@astryxdesign/core/TextInput'
import { Selector } from '@astryxdesign/core/Selector'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { FormLayout } from '@astryxdesign/core/FormLayout'
import { Dialog, DialogHeader } from '@astryxdesign/core/Dialog'
import { Drawer, DrawerHeader } from '@astryxdesign/core/Drawer'
import { Layout, LayoutContent } from '@astryxdesign/core/Layout'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Code } from '@astryxdesign/core/Code'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { Divider } from '@astryxdesign/core/Divider'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Center } from '@astryxdesign/core/Center'
import { Icon } from '@astryxdesign/core/Icon'

import { ApiError, api } from '../api'
import type { AlertItem, DecisionItem } from '../types'

interface Props {
  onDataChanged: () => void
}

const ACTION_FILTER_OPTIONS = [
  { value: 'all', label: '全部处置动作' },
  { value: 'ban', label: 'ban (阻断连接)' },
  { value: 'captcha', label: 'captcha (人机验证)' },
  { value: 'throttle', label: 'throttle (限速)' },
]

const BAN_TYPE_OPTIONS = [
  { value: 'ban', label: 'ban (阻断连接)' },
  { value: 'captcha', label: 'captcha (验证码挑战)' },
  { value: 'throttle', label: 'throttle (速率限制)' },
]

export function SecurityPanel({ onDataChanged }: Props) {
  const [subTab, setSubTab] = useState<'decisions' | 'alerts'>('decisions')

  const [decisions, setDecisions] = useState<DecisionItem[]>([])
  const [decLoading, setDecLoading] = useState(false)
  const [decSearch, setDecSearch] = useState('')
  const [decTypeFilter, setDecTypeFilter] = useState('all')
  const [excludeCapi, setExcludeCapi] = useState(false)

  // Add Decision Dialog
  const [showAddModal, setShowAddModal] = useState(false)
  const [banValue, setBanValue] = useState('')
  const [banDuration, setBanDuration] = useState('4h')
  const [banType, setBanType] = useState('ban')
  const [banReason, setBanReason] = useState('')
  const [bypassAllowlist, setBypassAllowlist] = useState(false)
  const [allowlistConflict, setAllowlistConflict] = useState<string | null>(null)
  const [submittingBan, setSubmittingBan] = useState(false)

  // Alerts state
  const [alerts, setAlerts] = useState<AlertItem[]>([])
  const [alertsLoading, setAlertsLoading] = useState(false)
  const [alertIpFilter, setAlertIpFilter] = useState('')
  const [alertScenarioFilter, setAlertScenarioFilter] = useState('')
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null)

  const [pendingDelete, setPendingDelete] = useState<
    | { kind: 'decision'; id: number; target: string }
    | { kind: 'alert'; id: number; scenario: string }
    | null
  >(null)
  const [deleting, setDeleting] = useState(false)

  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const loadDecisions = useCallback(async () => {
    setDecLoading(true)
    setErrorMsg(null)
    try {
      const list = await api.listDecisions({
        value: decSearch.trim(),
        type: decTypeFilter === 'all' ? '' : decTypeFilter,
        exclude_capi: excludeCapi ? 'true' : '',
      })
      setDecisions(list)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载封禁决策失败')
    } finally {
      setDecLoading(false)
    }
  }, [decSearch, decTypeFilter, excludeCapi])

  const loadAlerts = useCallback(async () => {
    setAlertsLoading(true)
    setErrorMsg(null)
    try {
      const list = await api.listAlerts({
        ip: alertIpFilter.trim(),
        scenario: alertScenarioFilter.trim(),
        limit: '100',
      })
      setAlerts(list)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载告警记录失败')
    } finally {
      setAlertsLoading(false)
    }
  }, [alertIpFilter, alertScenarioFilter])

  useEffect(() => {
    if (subTab === 'decisions') {
      void loadDecisions()
    } else {
      void loadAlerts()
    }
  }, [subTab, loadDecisions, loadAlerts])

  const handleAddDecision = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!banValue.trim()) return
    setSubmittingBan(true)
    setAllowlistConflict(null)
    setErrorMsg(null)
    try {
      await api.addDecision({
        value: banValue.trim(),
        duration: banDuration.trim() || '4h',
        type: banType,
        reason: banReason.trim(),
        bypass_allowlist: bypassAllowlist,
      })
      setShowAddModal(false)
      setBanValue('')
      setBanReason('')
      setBypassAllowlist(false)
      await loadDecisions()
      onDataChanged()
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.data?.allowlisted) {
        setAllowlistConflict(err.message)
      } else {
        setErrorMsg(err instanceof Error ? err.message : '添加封禁失败')
      }
    } finally {
      setSubmittingBan(false)
    }
  }

  const handleUnban = useCallback(
    async (id: number) => {
      setErrorMsg(null)
      try {
        await api.deleteDecisionById(id)
        await loadDecisions()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '解除封禁失败')
      }
    },
    [loadDecisions, onDataChanged],
  )

  const handleInspectAlert = useCallback(async (id: number) => {
    try {
      const detail = await api.getAlert(id)
      setSelectedAlert(detail)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '读取告警详情失败')
    }
  }, [])

  const handleDeleteAlert = useCallback(
    async (id: number) => {
      try {
        await api.deleteAlert(id)
        setSelectedAlert((prev) => (prev?.id === id ? null : prev))
        await loadAlerts()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '删除告警失败')
      }
    },
    [loadAlerts, onDataChanged],
  )

  const decisionColumns = useMemo<TableColumn<DecisionItem>[]>(
    () => [
      {
        key: 'id',
        header: 'ID',
        width: { type: 'pixel', value: 80 },
        renderCell: (d) => (
          <Text type="supporting" color="secondary" hasTabularNumbers>
            #{d.id}
          </Text>
        ),
      },
      {
        key: 'target',
        header: '目标 (Scope:Value)',
        renderCell: (d) => (
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Code>
              {d.scope}:{d.value}
            </Code>
            {d.country && <Badge variant="neutral" label={d.country} />}
          </HStack>
        ),
      },
      {
        key: 'type',
        header: '动作',
        width: { type: 'pixel', value: 130 },
        renderCell: (d) => (
          <Badge
            variant={d.simulated ? 'warning' : 'error'}
            label={d.simulated ? `(仿真) ${d.type}` : d.type}
          />
        ),
      },
      {
        key: 'scenario',
        header: '触发场景 / 原因',
        renderCell: (d) => (
          <Text type="code" maxLines={1}>
            {d.scenario}
          </Text>
        ),
      },
      {
        key: 'origin',
        header: '来源',
        width: { type: 'pixel', value: 110 },
        renderCell: (d) => <Badge variant="neutral" label={d.origin} />,
      },
      {
        key: 'remaining',
        header: '剩余时长',
        width: { type: 'pixel', value: 120 },
        renderCell: (d) => (
          <Text type="supporting" hasTabularNumbers>
            {d.remaining}
          </Text>
        ),
      },
      {
        key: 'actions',
        header: '操作',
        align: 'end',
        width: { type: 'pixel', value: 110 },
        renderCell: (d) => (
          <Button
            size="sm"
            variant="destructive"
            icon={<Icon icon={Trash2} size="xsm" />}
            label="解封"
            onClick={() =>
              setPendingDelete({
                kind: 'decision',
                id: d.id,
                target: `${d.scope}:${d.value}`,
              })
            }
          />
        ),
      },
    ],
    [],
  )

  const alertColumns = useMemo<TableColumn<AlertItem>[]>(
    () => [
      {
        key: 'id',
        header: 'ID',
        width: { type: 'pixel', value: 80 },
        renderCell: (al) => (
          <Text type="supporting" color="secondary" hasTabularNumbers>
            #{al.id}
          </Text>
        ),
      },
      {
        key: 'created_at',
        header: '触发时间',
        width: { type: 'pixel', value: 180 },
        renderCell: (al) => (
          <Text type="supporting" hasTabularNumbers>
            {al.created_at ? new Date(al.created_at).toLocaleString() : '-'}
          </Text>
        ),
      },
      {
        key: 'source',
        header: '源目标',
        renderCell: (al) => (
          <HStack gap={1.5} vAlign="center" wrap="wrap">
            <Code>{al.source?.value || al.source?.ip || '-'}</Code>
            {al.source?.cn && <Badge variant="neutral" label={al.source.cn} />}
          </HStack>
        ),
      },
      {
        key: 'scenario',
        header: '命中场景',
        renderCell: (al) => (
          <Text type="code" maxLines={1}>
            {al.scenario || al.message || '-'}
          </Text>
        ),
      },
      {
        key: 'events_count',
        header: '事件数',
        width: { type: 'pixel', value: 90 },
        align: 'end',
        renderCell: (al) => (
          <Text hasTabularNumbers>{al.events_count ?? 0}</Text>
        ),
      },
      {
        key: 'actions',
        header: '操作',
        align: 'end',
        width: { type: 'pixel', value: 190 },
        renderCell: (al) => (
          <HStack gap={1.5} justify="end" vAlign="center">
            <Button
              size="sm"
              variant="secondary"
              icon={<Icon icon={Eye} size="xsm" />}
              label="详情"
              clickAction={() => handleInspectAlert(al.id)}
            />
            {al.source?.ip && (
              <IconButton
                size="sm"
                variant="secondary"
                tooltip="对该源 IP 手动加封"
                label="对该源 IP 手动加封"
                icon={<Icon icon={Ban} size="sm" />}
                onClick={() => {
                  setBanValue(al.source?.ip ?? '')
                  setBanReason(`alert #${al.id} (${al.scenario ?? 'manual'})`)
                  setAllowlistConflict(null)
                  setBypassAllowlist(false)
                  setShowAddModal(true)
                }}
              />
            )}
            <IconButton
              size="sm"
              variant="destructive"
              tooltip="删除该条告警"
              label="删除该条告警"
              icon={<Icon icon={Trash2} size="sm" />}
              onClick={() =>
                setPendingDelete({
                  kind: 'alert',
                  id: al.id,
                  scenario: al.scenario || al.message || `#${al.id}`,
                })
              }
            />
          </HStack>
        ),
      },
    ],
    [handleInspectAlert],
  )

  return (
    <VStack gap={5}>
      <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
        <TabList
          value={subTab}
          onChange={(v) => setSubTab(v as 'decisions' | 'alerts')}
          hasDivider
        >
          <Tab value="decisions" label="活跃封禁决策 (Decisions)" />
          <Tab value="alerts" label="安全告警记录 (Alerts)" />
        </TabList>

        <HStack gap={2} vAlign="center">
          <Button
            size="sm"
            variant="secondary"
            icon={<Icon icon={RefreshCw} size="sm" />}
            label="刷新列表"
            onClick={() => (subTab === 'decisions' ? void loadDecisions() : void loadAlerts())}
          />
          <Button
            size="sm"
            variant="primary"
            icon={<Icon icon={Plus} size="sm" />}
            label="手动封禁 IP / 网段"
            onClick={() => {
              setAllowlistConflict(null)
              setBypassAllowlist(false)
              setShowAddModal(true)
            }}
          />
        </HStack>
      </HStack>

      {errorMsg && (
        <Banner
          status="error"
          title="操作失败"
          description={errorMsg}
          isDismissable
          onDismiss={() => setErrorMsg(null)}
          collapsible={false}
        />
      )}

      {subTab === 'decisions' ? (
        <VStack gap={4}>
          <Card padding={4}>
            <HStack gap={3} vAlign="end" wrap="wrap">
              <TextInput
                type="search"
                label="搜索目标值"
                isLabelHidden
                value={decSearch}
                onChange={(v) => setDecSearch(v)}
                placeholder="搜索 IP、CIDR 网段或目标值..."
                startIcon={<Icon icon={Search} size="sm" />}
                width={280}
              />

              <Selector
                label="筛选处置动作"
                isLabelHidden
                options={ACTION_FILTER_OPTIONS}
                value={decTypeFilter}
                onChange={(v) => setDecTypeFilter(v ?? 'all')}
                width={190}
              />

              <CheckboxInput
                label="仅看本地决策（排除 CAPI 社区黑名单）"
                value={excludeCapi}
                onChange={(checked) => setExcludeCapi(checked)}
              />
            </HStack>
          </Card>

          <Card padding={0}>
            {decLoading && decisions.length === 0 ? (
              <Center minHeight={200}>
                <Spinner label="正在读取活跃封禁列表..." />
              </Center>
            ) : (
              <Table
                data={decisions}
                columns={decisionColumns}
                idKey="id"
                hasHover
                emptyState={
                  <EmptyState
                    title="当前没有匹配的活跃封禁决策"
                    description="可通过右上角「手动封禁 IP / 网段」主动下发拦截策略。"
                    isCompact
                  />
                }
              />
            )}
          </Card>
        </VStack>
      ) : (
        <VStack gap={4}>
          <Card padding={4}>
            <HStack gap={3} vAlign="center" wrap="wrap">
              <TextInput
                type="search"
                label="按源 IP 筛选"
                isLabelHidden
                value={alertIpFilter}
                onChange={(v) => setAlertIpFilter(v)}
                placeholder="按源 IP 精确筛选 (如 203.0.113.10)"
                width={260}
              />
              <TextInput
                type="search"
                label="按场景筛选"
                isLabelHidden
                value={alertScenarioFilter}
                onChange={(v) => setAlertScenarioFilter(v)}
                placeholder="按场景名称筛选 (如 crowdsecurity/ssh-bf)"
                width={300}
              />
            </HStack>
          </Card>

          <Card padding={0}>
            {alertsLoading && alerts.length === 0 ? (
              <Center minHeight={200}>
                <Spinner label="正在读取安全告警..." />
              </Center>
            ) : (
              <Table
                data={alerts}
                columns={alertColumns}
                idKey="id"
                hasHover
                emptyState={
                  <EmptyState
                    title="暂无安全告警记录"
                    description="当采集器发现异常日志并触发漏桶溢出时，告警会实时记录在此。"
                    isCompact
                  />
                }
              />
            )}
          </Card>
        </VStack>
      )}

      {/* Manual Add Decision Dialog */}
      <Dialog
        isOpen={showAddModal}
        onOpenChange={setShowAddModal}
        width={480}
        purpose="form"
        padding={5}
      >
        <VStack gap={4}>
          <DialogHeader
            title="新增手动封禁决策"
            subtitle="决策将同步写入本地数据库并立即由防火墙或网关 Bouncer 拉取生效"
            onOpenChange={setShowAddModal}
          />

          <form onSubmit={(e) => void handleAddDecision(e)}>
            <VStack gap={4}>
              <FormLayout>
                <TextInput
                  label="目标 IP 或 CIDR 网段"
                  value={banValue}
                  onChange={(v) => setBanValue(v)}
                  placeholder="例如 203.0.113.42 或 198.51.100.0/24"
                  isRequired
                  width="100%"
                />

                <Selector
                  label="处置动作类型"
                  options={BAN_TYPE_OPTIONS}
                  value={banType}
                  onChange={(v) => setBanType(v ?? 'ban')}
                  width="100%"
                />

                <VStack gap={1.5}>
                  <TextInput
                    label="封禁持续时长 (Go Duration)"
                    value={banDuration}
                    onChange={(v) => setBanDuration(v)}
                    placeholder="4h / 24h / 168h"
                    isRequired
                    width="100%"
                  />
                  <HStack gap={1.5} wrap="wrap">
                    {['1h', '4h', '24h', '168h'].map((preset) => (
                      <Button
                        key={preset}
                        size="sm"
                        variant={banDuration === preset ? 'primary' : 'secondary'}
                        label={preset}
                        onClick={() => setBanDuration(preset)}
                      />
                    ))}
                  </HStack>
                </VStack>

                <TextInput
                  label="封禁原因 / 备注"
                  isOptional
                  value={banReason}
                  onChange={(v) => setBanReason(v)}
                  placeholder="默认标记为 manual 'ban' from crowdsec-ui"
                  width="100%"
                />
              </FormLayout>

              {allowlistConflict && (
                <VStack gap={2}>
                  <Banner
                    status="warning"
                    title="目标命中了受信任白名单"
                    description={allowlistConflict}
                    collapsible={false}
                  />
                  <CheckboxInput
                    label="强制绕过白名单执行封禁 (--bypass-allowlist)"
                    value={bypassAllowlist}
                    onChange={(checked) => setBypassAllowlist(checked)}
                  />
                </VStack>
              )}

              <HStack justify="end" gap={2}>
                <Button
                  variant="secondary"
                  label="取消"
                  onClick={() => setShowAddModal(false)}
                />
                <Button
                  type="submit"
                  variant="primary"
                  label="确认下发封禁"
                  isLoading={submittingBan}
                />
              </HStack>
            </VStack>
          </form>
        </VStack>
      </Dialog>

      {/* Alert Detail Inspector Drawer */}
      <Drawer
        isOpen={selectedAlert !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedAlert(null)
        }}
        label={selectedAlert ? `告警详情 #${selectedAlert.id}` : '告警详情'}
        width={560}
      >
        <Layout
          header={
            <DrawerHeader
              title={selectedAlert ? `告警详情 #${selectedAlert.id}` : '告警详情'}
              subtitle={selectedAlert?.uuid}
              hasDivider
              onOpenChange={(open) => {
                if (!open) setSelectedAlert(null)
              }}
            />
          }
          content={
            <LayoutContent padding={5}>
              {selectedAlert && (
                <VStack gap={5}>
                  <MetadataList columns={2}>
                    <MetadataListItem label="命中场景">
                      <Code>{selectedAlert.scenario || '-'}</Code>
                    </MetadataListItem>
                    <MetadataListItem label="检测节点">
                      <Code>{selectedAlert.machine_id}</Code>
                    </MetadataListItem>
                    <MetadataListItem label="源目标">
                      <Code>
                        {selectedAlert.source?.scope}:{selectedAlert.source?.value}
                      </Code>
                    </MetadataListItem>
                    <MetadataListItem label="归属国家 / ASN">
                      <Text>
                        {selectedAlert.source?.cn || '-'} {selectedAlert.source?.as_name || ''}
                      </Text>
                    </MetadataListItem>
                    <MetadataListItem label="漏桶容量 / 速率">
                      <Code>
                        {selectedAlert.capacity ?? 0} / {selectedAlert.leakspeed || '-'}
                      </Code>
                    </MetadataListItem>
                    <MetadataListItem label="创建时间">
                      <Text type="supporting" hasTabularNumbers>
                        {selectedAlert.created_at}
                      </Text>
                    </MetadataListItem>
                  </MetadataList>

                  {selectedAlert.decisions && selectedAlert.decisions.length > 0 && (
                    <VStack gap={2}>
                      <Divider />
                      <Heading level={4}>关联决策 ({selectedAlert.decisions.length})</Heading>
                      {selectedAlert.decisions.map((d) => (
                        <Card key={d.id} padding={3} variant="muted">
                          <HStack justify="between" vAlign="center">
                            <HStack gap={2} vAlign="center">
                              <Badge variant="error" label={d.type ?? 'ban'} />
                              <Code>
                                {d.scope}:{d.value}
                              </Code>
                            </HStack>
                            <Text type="supporting" color="secondary" hasTabularNumbers>
                              剩余 {d.duration}
                            </Text>
                          </HStack>
                        </Card>
                      ))}
                    </VStack>
                  )}

                  {selectedAlert.meta && selectedAlert.meta.length > 0 && (
                    <VStack gap={2}>
                      <Divider />
                      <Heading level={4}>告警元数据 (Meta)</Heading>
                      <CodeBlock
                        language="yaml"
                        width="100%"
                        code={selectedAlert.meta.map((m) => `${m.key}: ${m.value}`).join('\n')}
                      />
                    </VStack>
                  )}

                  {selectedAlert.events && selectedAlert.events.length > 0 && (
                    <VStack gap={2}>
                      <Divider />
                      <Heading level={4}>
                        触发事件样本 ({selectedAlert.events.length})
                      </Heading>
                      <CodeBlock
                        language="json"
                        width="100%"
                        maxHeight={320}
                        code={JSON.stringify(selectedAlert.events.slice(0, 15), null, 2)}
                      />
                    </VStack>
                  )}
                </VStack>
              )}
            </LayoutContent>
          }
        />
      </Drawer>

      <AlertDialog
        isOpen={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open && !deleting) setPendingDelete(null)
        }}
        title={
          pendingDelete?.kind === 'decision'
            ? `确认解除「${pendingDelete.target}」的封禁？`
            : `确认删除告警 #${pendingDelete?.id ?? ''}？`
        }
        description={
          pendingDelete?.kind === 'decision'
            ? '解除后，防火墙和网关处置器将在下次同步时立即恢复该目标的访问权限。'
            : `即将永久删除告警记录（${pendingDelete?.scenario ?? ''}）及其关联事件样本，此操作不可撤销。`
        }
        actionLabel={pendingDelete?.kind === 'decision' ? '确认解封' : '确认删除'}
        cancelLabel="取消"
        actionVariant="destructive"
        isActionLoading={deleting}
        onAction={async () => {
          if (!pendingDelete) return
          setDeleting(true)
          try {
            if (pendingDelete.kind === 'decision') {
              await handleUnban(pendingDelete.id)
            } else {
              await handleDeleteAlert(pendingDelete.id)
            }
            setPendingDelete(null)
          } finally {
            setDeleting(false)
          }
        }}
      />
    </VStack>
  )
}
