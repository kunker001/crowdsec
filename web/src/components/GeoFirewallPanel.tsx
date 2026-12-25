import { useCallback, useEffect, useState } from 'react'
import {
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react'
import { AlertDialog } from '@astryxdesign/core/AlertDialog'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { Center } from '@astryxdesign/core/Center'
import { Code } from '@astryxdesign/core/Code'
import { Divider } from '@astryxdesign/core/Divider'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Grid } from '@astryxdesign/core/Grid'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { Switch } from '@astryxdesign/core/Switch'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'

import { api } from '../api'
import type { GeoFirewallStatus } from '../types'

interface Props {
  onDataChanged: () => void
}

type AllowlistRow = { value: string }

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

function formatTime(iso: string): string {
  if (!iso) return '尚未更新'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

export function GeoFirewallPanel({ onDataChanged }: Props) {
  const [status, setStatus] = useState<GeoFirewallStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState<'toggle' | 'update' | 'save' | 'add' | 'remove' | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [infoMsg, setInfoMsg] = useState<string | null>(null)

  const [wanInput, setWanInput] = useState('')
  const [autoUpdate, setAutoUpdate] = useState(true)
  const [intervalHours, setIntervalHours] = useState('168')
  const [allowInput, setAllowInput] = useState('')

  const [confirmDisable, setConfirmDisable] = useState(false)
  const [pendingDelete, setPendingDelete] = useState<string | null>(null)

  const syncForm = (st: GeoFirewallStatus) => {
    setWanInput(st.wan_interface)
    setAutoUpdate(st.auto_update)
    setIntervalHours(String(st.update_interval_hours || 168))
  }

  const loadStatus = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const st = await api.getGeoFirewallStatus()
      setStatus(st)
      syncForm(st)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载境外 IP 防护状态失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  const handleEnable = async () => {
    setBusy('toggle')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const st = await api.enableGeoFirewall({
        wan_interface: wanInput.trim(),
        auto_add_client_ip: true,
      })
      setStatus(st)
      syncForm(st)
      setInfoMsg(
        `已开启内核级中国大陆白名单防护（${st.effective_wan_interface || 'WAN'}，共 ${st.cidr_count} 条网段）` +
          (st.client_ip ? `，已自动确认放行当前 IP ${st.client_ip}/32` : ''),
      )
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '开启境外 IP 防护失败')
    } finally {
      setBusy(null)
    }
  }

  const handleDisable = async () => {
    setBusy('toggle')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const st = await api.disableGeoFirewall()
      setStatus(st)
      syncForm(st)
      setConfirmDisable(false)
      setInfoMsg('已关闭境外 IP 防护，内核表 inet geo_cn_only 已移除（原有防火墙与 CrowdSec 不受影响）')
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '关闭境外 IP 防护失败')
    } finally {
      setBusy(null)
    }
  }

  const handleUpdateCIDRs = async () => {
    setBusy('update')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const res = await api.updateGeoFirewallCIDRs()
      setStatus(res.status)
      syncForm(res.status)
      setInfoMsg(
        `中国大陆 IP 库更新成功，共加载 ${res.updated_cidrs} 条 IPv4 CIDR` +
          (res.status.enabled ? '，并已原子重载生效' : ''),
      )
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '更新中国大陆 IP 库失败')
    } finally {
      setBusy(null)
    }
  }

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy('save')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const st = await api.updateGeoFirewallConfig({
        wan_interface: wanInput.trim(),
        auto_update: autoUpdate,
        update_interval_hours: Number(intervalHours) || 168,
      })
      setStatus(st)
      syncForm(st)
      setInfoMsg('防护策略与自动更新配置已保存')
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '保存配置失败')
    } finally {
      setBusy(null)
    }
  }

  const handleAddAllowlist = async (values: string[]) => {
    if (values.length === 0) return
    setBusy('add')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const res = await api.addGeoFirewallAllowlist(values)
      setStatus(res.status)
      setAllowInput('')
      setInfoMsg(
        `已新增 ${res.added} 条自定义放行条目` +
          (res.status.enabled ? '，nftables 规则已实时重载' : ''),
      )
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '添加放行 IP 失败')
    } finally {
      setBusy(null)
    }
  }

  const handleRemoveAllowlist = async (value: string) => {
    setBusy('remove')
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const res = await api.removeGeoFirewallAllowlist([value])
      setStatus(res.status)
      setPendingDelete(null)
      setInfoMsg(
        `已移除 ${value}` + (res.status.enabled ? '，nftables 规则已实时重载' : ''),
      )
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '移除放行 IP 失败')
    } finally {
      setBusy(null)
    }
  }

  if (loading && !status) {
    return (
      <Center minHeight={260}>
        <Spinner size="lg" label="正在读取内核防火墙状态..." />
      </Center>
    )
  }

  if (!status) return null

  const allowRows: AllowlistRow[] = status.allowlist.map((value) => ({ value }))
  const allowColumns: TableColumn<AllowlistRow>[] = [
    {
      key: 'value',
      header: '放行 IPv4 / CIDR',
      renderCell: (row) => <Code>{row.value}</Code>,
    },
    {
      key: 'actions',
      header: '操作',
      align: 'end',
      width: { type: 'pixel', value: 90 },
      renderCell: (row) => (
        <IconButton
          icon={<Icon icon={Trash2} size="sm" />}
          label={`移除 ${row.value}`}
          variant="ghost"
          size="sm"
          onClick={() => setPendingDelete(row.value)}
        />
      ),
    },
  ]

  return (
    <VStack gap={5}>
      {!status.supported && (
        <Banner
          status="warning"
          title="当前环境不支持直接操作内核 nftables"
          description={status.unsupported_reason || '仅支持运行 nftables 的 Linux 宿主机；配置仍可正常预览与保存。'}
          collapsible={false}
        />
      )}

      {status.legacy_service_detected && (
        <Banner
          status="info"
          title="检测到旧版独立 geo-cn-only systemd 服务"
          description="已内置由 crowdsec-ui 统一管理与定时更新；确认新页面运行正常后，可在服务器执行：systemctl disable --now geo-cn-only.service geo-cn-only-update.timer"
          collapsible={false}
        />
      )}

      {errorMsg && (
        <Banner status="error" title="操作失败" description={errorMsg} collapsible={false} />
      )}
      {status.last_error && !errorMsg && (
        <Banner status="warning" title="最近一次后台任务告警" description={status.last_error} collapsible={false} />
      )}
      {infoMsg && (
        <Banner status="success" title="操作成功" description={infoMsg} collapsible={false} />
      )}

      {/* Top Status & Control Card */}
      <Card padding={5} elevation="low">
        <VStack gap={4}>
          <HStack justify="between" vAlign="center" gap={3} wrap="wrap">
            <HStack gap={3} vAlign="center">
              <StatusDot
                variant={status.active ? 'success' : status.enabled ? 'warning' : 'neutral'}
                isPulsing={status.active}
                label={status.active ? '防护生效中' : '未启用'}
              />
              <VStack gap={0.5}>
                <HStack gap={2} vAlign="center">
                  <Heading level={3}>内核级仅放行中国大陆入站（table inet geo_cn_only）</Heading>
                  <Badge
                    variant={status.active ? 'success' : status.enabled ? 'warning' : 'neutral'}
                    label={status.active ? '生效中' : status.enabled ? '已开启（待应用）' : '未启用'}
                  />
                </HStack>
                <Text type="supporting" color="secondary">
                  挂载于公网网卡 input 与 forward 链（priority -20），保留出站回包、内网、Docker 网桥与自定义白名单，其余境外 IPv4 首包直接丢弃。
                </Text>
              </VStack>
            </HStack>

            <HStack gap={2} wrap="wrap">
              <Button
                variant="secondary"
                size="sm"
                icon={<Icon icon={RefreshCw} size="sm" />}
                label="立即更新 CN IP 库"
                isLoading={busy === 'update'}
                onClick={() => void handleUpdateCIDRs()}
              />
              {status.enabled ? (
                <Button
                  variant="destructive"
                  size="sm"
                  icon={<Icon icon={ShieldOff} size="sm" />}
                  label="关闭境外防护"
                  isLoading={busy === 'toggle'}
                  onClick={() => setConfirmDisable(true)}
                />
              ) : (
                <Button
                  variant="primary"
                  size="sm"
                  icon={<Icon icon={ShieldCheck} size="sm" />}
                  label="开启境外防护"
                  isDisabled={!status.supported}
                  isLoading={busy === 'toggle'}
                  onClick={() => void handleEnable()}
                />
              )}
            </HStack>
          </HStack>

          <Divider />

          <MetadataList columns={2}>
            <MetadataListItem label="生效网卡">
              {status.effective_wan_interface ? (
                <Code>{status.effective_wan_interface}</Code>
              ) : (
                '未检测到'
              )}
            </MetadataListItem>
            <MetadataListItem label="上次更新">
              {formatTime(status.last_updated_at)}
            </MetadataListItem>
            <MetadataListItem label="下次自动更新">
              {status.enabled && status.auto_update
                ? formatTime(status.next_update_at)
                : '未开启自动更新'}
            </MetadataListItem>
            <MetadataListItem label="状态目录">
              <Code>{status.state_dir}</Code>
            </MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      {/* KPI Drop Counters */}
      <Grid gap={4} columns={{ minWidth: 200, max: 4, repeat: 'fit' }}>
        <Card padding={4} elevation="low">
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              宿主机入站拦截 (input)
            </Text>
            <Heading level={2}>{status.stats.input_dropped_packets.toLocaleString()}</Heading>
            <Text type="supporting" color="secondary">
              累计丢弃 {formatBytes(status.stats.input_dropped_bytes)}
            </Text>
          </VStack>
        </Card>
        <Card padding={4} elevation="low">
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              容器转发拦截 (forward)
            </Text>
            <Heading level={2}>{status.stats.forward_dropped_packets.toLocaleString()}</Heading>
            <Text type="supporting" color="secondary">
              累计丢弃 {formatBytes(status.stats.forward_dropped_bytes)}
            </Text>
          </VStack>
        </Card>
        <Card padding={4} elevation="low">
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              中国大陆 IPv4 网段
            </Text>
            <Heading level={2}>{status.cidr_count.toLocaleString()}</Heading>
            <Text type="supporting" color="secondary">
              自动归并去重
            </Text>
          </VStack>
        </Card>
        <Card padding={4} elevation="low">
          <VStack gap={1}>
            <Text type="supporting" color="secondary">
              自定义白名单条目
            </Text>
            <Heading level={2}>{status.allowlist.length.toLocaleString()}</Heading>
            <Text type="supporting" color="secondary">
              境外可访问特例
            </Text>
          </VStack>
        </Card>
      </Grid>

      <Grid gap={5} columns={{ minWidth: 320, max: 2, repeat: 'fit' }}>
        {/* Custom Allowlist */}
        <Card padding={5} elevation="low">
          <VStack gap={4}>
            <HStack justify="between" vAlign="center" gap={2} wrap="wrap">
              <VStack gap={0.5}>
                <Heading level={4}>自定义白名单（优先放行）</Heading>
                <Text type="supporting" color="secondary">
                  建议保留管理员 SSH IP，防止误封无法连接。
                </Text>
              </VStack>
              {status.client_ip && !status.allowlist.includes(`${status.client_ip}/32`) && (
                <Button
                  size="sm"
                  variant="secondary"
                  label={`放行当前 IP (${status.client_ip})`}
                  isLoading={busy === 'add'}
                  onClick={() => void handleAddAllowlist([status.client_ip])}
                />
              )}
            </HStack>

            <form
              onSubmit={(e) => {
                e.preventDefault()
                const vals = allowInput
                  .split(/[\s,]+/)
                  .map((s) => s.trim())
                  .filter(Boolean)
                void handleAddAllowlist(vals)
              }}
            >
              <HStack gap={2} vAlign="end">
                <TextInput
                  label="新增 IPv4 或 CIDR（多个用逗号/空格分隔）"
                  value={allowInput}
                  onChange={(v) => setAllowInput(v)}
                  placeholder="例如: 203.0.113.10 或 198.51.100.0/24"
                  width="100%"
                />
                <Button
                  type="submit"
                  variant="primary"
                  icon={<Icon icon={Plus} size="sm" />}
                  label="添加"
                  isLoading={busy === 'add'}
                />
              </HStack>
            </form>

            <Table
              data={allowRows}
              columns={allowColumns}
              idKey="value"
              density="compact"
              emptyState={
                <EmptyState
                  title="暂无自定义白名单"
                  description="仅放行内网保留段与中国大陆 IPv4 网段；开启防护时将自动尝试加入当前管理端 IP。"
                  isCompact
                />
              }
            />
          </VStack>
        </Card>

        {/* Built-in Scheduler & Interface Settings */}
        <Card padding={5} elevation="low">
          <form onSubmit={(e) => void handleSaveConfig(e)}>
            <VStack gap={4}>
              <VStack gap={0.5}>
                <Heading level={4}>网卡与内置定时更新</Heading>
                <Text type="supporting" color="secondary">
                  无需额外配置 systemd timer，由 crowdsec-ui 内置调度自动刷新中国大陆 IP 库。
                </Text>
              </VStack>

              <TextInput
                label="公网网卡名称（留空自动识别默认路由网卡）"
                value={wanInput}
                onChange={(v) => setWanInput(v)}
                placeholder={status.detected_wan_interface || '例如: eth0'}
                width="100%"
              />

              <Switch
                label="启用自动更新 CN IP 库"
                description="开启后将在到期时自动下载校验并原子重载 nftables"
                value={autoUpdate}
                onChange={(checked) => setAutoUpdate(checked)}
              />

              <Selector
                label="更新周期"
                value={intervalHours}
                onChange={(v) => setIntervalHours(v ?? '168')}
                options={[
                  { value: '24', label: '每 24 小时（每天）' },
                  { value: '72', label: '每 72 小时（每 3 天）' },
                  { value: '168', label: '每 168 小时（每周）' },
                  { value: '720', label: '每 720 小时（每月）' },
                ]}
              />

              <Banner
                status="warning"
                title="HTTPS 证书续签提醒"
                description="启用境外入站屏蔽后，Let's Encrypt HTTP-01（境外节点回连 80 端口）会受影响，建议改用 DNS-01 验证或将校验源加入左侧白名单。"
                collapsible={false}
              />

              <HStack justify="end">
                <Button
                  type="submit"
                  variant="primary"
                  label="保存配置"
                  isLoading={busy === 'save'}
                />
              </HStack>
            </VStack>
          </form>
        </Card>
      </Grid>

      <AlertDialog
        isOpen={confirmDisable}
        onOpenChange={(open) => {
          if (!open && busy !== 'toggle') setConfirmDisable(false)
        }}
        title="确认关闭境外 IP 防护？"
        description="关闭后将移除内核表 inet geo_cn_only，所有端口恢复对全球 IPv4 开放（原有防火墙及 CrowdSec 实时封禁仍继续生效）。"
        actionLabel="确认关闭"
        cancelLabel="取消"
        actionVariant="destructive"
        isActionLoading={busy === 'toggle'}
        onAction={() => void handleDisable()}
      />

      <AlertDialog
        isOpen={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open && busy !== 'remove') setPendingDelete(null)
        }}
        title="确认移除白名单条目？"
        description={
          pendingDelete
            ? `将从自定义放行列表中移除 ${pendingDelete}，并立即重载防火墙规则。如果该 IP 属于境外地址，移除后将无法访问服务器。`
            : ''
        }
        actionLabel="确认移除"
        cancelLabel="取消"
        actionVariant="destructive"
        isActionLoading={busy === 'remove'}
        onAction={() => {
          if (pendingDelete) void handleRemoveAllowlist(pendingDelete)
        }}
      />
    </VStack>
  )
}
