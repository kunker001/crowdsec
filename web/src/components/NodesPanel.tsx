import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  CheckCircle2,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { AlertDialog } from '@astryxdesign/core/AlertDialog'
import { Card } from '@astryxdesign/core/Card'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { Heading } from '@astryxdesign/core/Heading'
import { Text } from '@astryxdesign/core/Text'
import { Button } from '@astryxdesign/core/Button'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { TextInput } from '@astryxdesign/core/TextInput'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Code } from '@astryxdesign/core/Code'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Center } from '@astryxdesign/core/Center'
import { Icon } from '@astryxdesign/core/Icon'

import { api } from '../api'
import type { BouncerItem, MachineItem } from '../types'

interface Props {
  onDataChanged: () => void
}

export function NodesPanel({ onDataChanged }: Props) {
  const [bouncers, setBouncers] = useState<BouncerItem[]>([])
  const [machines, setMachines] = useState<MachineItem[]>([])
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const [newBouncerName, setNewBouncerName] = useState('')
  const [creatingBouncer, setCreatingBouncer] = useState(false)
  const [createdKeyInfo, setCreatedKeyInfo] = useState<{ name: string; key: string } | null>(null)

  const [newMachineId, setNewMachineId] = useState('')
  const [newMachineIp, setNewMachineIp] = useState('')
  const [creatingMachine, setCreatingMachine] = useState(false)
  const [createdMachinePwd, setCreatedMachinePwd] = useState<{ id: string; password: string } | null>(null)

  const [pendingDelete, setPendingDelete] = useState<{
    kind: 'bouncer' | 'machine'
    name: string
  } | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadAll = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const [bList, mList] = await Promise.all([api.listBouncers(), api.listMachines()])
      setBouncers(bList)
      setMachines(mList)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载节点与处置器失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  const handleCreateBouncer = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newBouncerName.trim()) return
    setCreatingBouncer(true)
    setErrorMsg(null)
    try {
      const res = await api.createBouncer({ name: newBouncerName.trim() })
      setCreatedKeyInfo({ name: res.name, key: res.api_key })
      setNewBouncerName('')
      await loadAll()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '创建 Bouncer 失败')
    } finally {
      setCreatingBouncer(false)
    }
  }

  const handleDeleteBouncer = useCallback(
    async (name: string) => {
      setErrorMsg(null)
      try {
        await api.deleteBouncer(name)
        await loadAll()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '删除 Bouncer 失败')
      }
    },
    [loadAll, onDataChanged],
  )

  const handleCreateMachine = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newMachineId.trim()) return
    setCreatingMachine(true)
    setErrorMsg(null)
    try {
      const res = await api.createMachine({
        machine_id: newMachineId.trim(),
        ip_address: newMachineIp.trim(),
        auto_validate: true,
      })
      setCreatedMachinePwd({ id: res.machine_id, password: res.password })
      setNewMachineId('')
      setNewMachineIp('')
      await loadAll()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '注册检测节点失败')
    } finally {
      setCreatingMachine(false)
    }
  }

  const handleValidateMachine = useCallback(
    async (machineId: string) => {
      setErrorMsg(null)
      try {
        await api.validateMachine(machineId)
        await loadAll()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '审核节点失败')
      }
    },
    [loadAll, onDataChanged],
  )

  const handleDeleteMachine = useCallback(
    async (machineId: string) => {
      setErrorMsg(null)
      try {
        await api.deleteMachine(machineId)
        await loadAll()
        onDataChanged()
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : '删除节点失败')
      }
    },
    [loadAll, onDataChanged],
  )

  const bouncerColumns = useMemo<TableColumn<BouncerItem>[]>(
    () => [
      {
        key: 'name',
        header: '组件名称',
        renderCell: (b) => <Code>{b.name}</Code>,
      },
      {
        key: 'status',
        header: '状态',
        width: { type: 'pixel', value: 110 },
        renderCell: (b) => (
          <HStack gap={1.5} vAlign="center">
            <StatusDot
              variant={b.revoked ? 'error' : 'success'}
              label={b.revoked ? '已吊销' : '有效'}
            />
            <Text type="supporting">{b.revoked ? '已吊销' : '有效'}</Text>
          </HStack>
        ),
      },
      {
        key: 'ip',
        header: '客户端 IP',
        width: { type: 'pixel', value: 140 },
        renderCell: (b) => <Code>{b.ip_address || '-'}</Code>,
      },
      {
        key: 'type',
        header: '类型与版本',
        renderCell: (b) => (
          <Text type="supporting" maxLines={1}>
            {b.type || '-'} {b.version ? `(${b.version})` : ''}
          </Text>
        ),
      },
      {
        key: 'last_pull',
        header: '最近拉取 (Last Pull)',
        width: { type: 'pixel', value: 190 },
        renderCell: (b) => (
          <Text type="supporting" hasTabularNumbers>
            {b.last_pull ? new Date(b.last_pull).toLocaleString() : '尚未拉取'}
          </Text>
        ),
      },
      {
        key: 'actions',
        header: '操作',
        align: 'end',
        width: { type: 'pixel', value: 100 },
        renderCell: (b) => (
          <Button
            size="sm"
            variant="destructive"
            icon={<Icon icon={Trash2} size="xsm" />}
            label="吊销"
            onClick={() => setPendingDelete({ kind: 'bouncer', name: b.name })}
          />
        ),
      },
    ],
    [],
  )

  const machineColumns = useMemo<TableColumn<MachineItem>[]>(
    () => [
      {
        key: 'machine_id',
        header: 'Machine ID',
        renderCell: (m) => <Code>{m.machine_id}</Code>,
      },
      {
        key: 'validated',
        header: '审核状态',
        width: { type: 'pixel', value: 110 },
        renderCell: (m) => (
          <Badge
            variant={m.is_validated ? 'success' : 'warning'}
            label={m.is_validated ? '已审核' : '待审核'}
          />
        ),
      },
      {
        key: 'heartbeat',
        header: '实时心跳',
        width: { type: 'pixel', value: 150 },
        renderCell: (m) => (
          <HStack gap={1.5} vAlign="center">
            <StatusDot
              variant={m.is_active ? 'success' : 'neutral'}
              isPulsing={m.is_active}
              label={m.is_active ? '在线' : '离线'}
            />
            <Text type="supporting" hasTabularNumbers>
              {m.heartbeat_age === '-' ? '无心跳' : `${m.heartbeat_age} 前`}
            </Text>
          </HStack>
        ),
      },
      {
        key: 'ip',
        header: 'IP 地址',
        width: { type: 'pixel', value: 140 },
        renderCell: (m) => <Code>{m.ip_address || '-'}</Code>,
      },
      {
        key: 'version',
        header: '引擎版本 / OS',
        renderCell: (m) => (
          <Text type="supporting" maxLines={1}>
            {m.version || '-'} {m.os ? `· ${m.os}` : ''}
          </Text>
        ),
      },
      {
        key: 'actions',
        header: '操作',
        align: 'end',
        width: { type: 'pixel', value: 180 },
        renderCell: (m) => (
          <HStack gap={1.5} justify="end" vAlign="center">
            {!m.is_validated && (
              <Button
                size="sm"
                variant="primary"
                icon={<Icon icon={CheckCircle2} size="xsm" />}
                label="批准"
                clickAction={() => handleValidateMachine(m.machine_id)}
              />
            )}
            <Button
              size="sm"
              variant="destructive"
              icon={<Icon icon={Trash2} size="xsm" />}
              label="删除"
              onClick={() => setPendingDelete({ kind: 'machine', name: m.machine_id })}
            />
          </HStack>
        ),
      },
    ],
    [handleValidateMachine],
  )

  return (
    <VStack gap={6}>
      {errorMsg && (
        <Banner
          status="error"
          title="节点管理操作失败"
          description={errorMsg}
          isDismissable
          onDismiss={() => setErrorMsg(null)}
          collapsible={false}
        />
      )}

      {/* Bouncers Section */}
      <Card padding={5}>
        <VStack gap={4}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <VStack gap={0.5}>
              <Heading level={3}>处置器实例 (Remediation Bouncers · {bouncers.length})</Heading>
              <Text type="supporting" color="secondary">
                用于 nftables 防火墙、OpenResty、Nginx 或 Cloudflare 等拦截器拉取封禁决策列表
              </Text>
            </VStack>

            <form onSubmit={(e) => void handleCreateBouncer(e)}>
              <HStack gap={2} vAlign="end" wrap="wrap">
                <TextInput
                  label="新 Bouncer 名称"
                  isLabelHidden
                  value={newBouncerName}
                  onChange={(v) => setNewBouncerName(v)}
                  placeholder="输入名称 (如 openresty-bouncer)"
                  width={240}
                />
                <Button
                  type="submit"
                  variant="primary"
                  icon={<Icon icon={Plus} size="sm" />}
                  label="签发 API 密钥"
                  isLoading={creatingBouncer}
                />
                <Button
                  variant="secondary"
                  icon={<Icon icon={RefreshCw} size="sm" />}
                  label="刷新"
                  onClick={() => void loadAll()}
                />
              </HStack>
            </form>
          </HStack>

          {createdKeyInfo && (
            <Banner
              status="success"
              title={`已为「${createdKeyInfo.name}」生成一次性 API 密钥`}
              description="数据库中仅存储 SHA-512 哈希摘要，关闭后无法再次查看明文，请立即复制保存："
              isDismissable
              onDismiss={() => setCreatedKeyInfo(null)}
              collapsible={false}
            >
              <CodeBlock
                code={createdKeyInfo.key}
                hasLanguageLabel={false}
                width="100%"
              />
            </Banner>
          )}

          {loading && bouncers.length === 0 ? (
            <Center minHeight={160}>
              <Spinner label="正在读取处置器列表..." />
            </Center>
          ) : (
            <Table
              data={bouncers}
              columns={bouncerColumns}
              idKey="id"
              hasHover
              emptyState={
                <EmptyState
                  title="尚未注册任何 Bouncer"
                  description="在右上方输入组件名称即可签发新的 API Key。"
                  isCompact
                />
              }
            />
          )}
        </VStack>
      </Card>

      {/* Machines Section */}
      <Card padding={5}>
        <VStack gap={4}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <VStack gap={0.5}>
              <Heading level={3}>日志检测节点 (Log Processor Machines · {machines.length})</Heading>
              <Text type="supporting" color="secondary">
                采集日志并将触发漏桶溢出的告警推送至本地 API 的检测代理实例
              </Text>
            </VStack>

            <form onSubmit={(e) => void handleCreateMachine(e)}>
              <HStack gap={2} vAlign="end" wrap="wrap">
                <TextInput
                  label="新节点 Machine ID"
                  isLabelHidden
                  value={newMachineId}
                  onChange={(v) => setNewMachineId(v)}
                  placeholder="新节点 ID (如 sensor-02)"
                  width={190}
                />
                <TextInput
                  label="节点 IP"
                  isLabelHidden
                  value={newMachineIp}
                  onChange={(v) => setNewMachineIp(v)}
                  placeholder="节点 IP (可选)"
                  width={150}
                />
                <Button
                  type="submit"
                  variant="secondary"
                  icon={<Icon icon={Plus} size="sm" />}
                  label="注册节点"
                  isLoading={creatingMachine}
                />
              </HStack>
            </form>
          </HStack>

          {createdMachinePwd && (
            <Banner
              status="info"
              title={`检测节点「${createdMachinePwd.id}」已创建并自动审核通过`}
              description="请复制以下连接密码配置至目标节点的 local_api_credentials.yaml："
              isDismissable
              onDismiss={() => setCreatedMachinePwd(null)}
              collapsible={false}
            >
              <CodeBlock
                code={createdMachinePwd.password}
                hasLanguageLabel={false}
                width="100%"
              />
            </Banner>
          )}

          <Table
            data={machines}
            columns={machineColumns}
            idKey="id"
            hasHover
            emptyState={
              <EmptyState
                title="暂无已注册的检测节点"
                description="单机部署下会自动注册本机 Machine；分布式部署可在此注册和批准远程采集节点。"
                isCompact
              />
            }
          />
        </VStack>
      </Card>

      <AlertDialog
        isOpen={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open && !deleting) setPendingDelete(null)
        }}
        title={
          pendingDelete?.kind === 'bouncer'
            ? `确认吊销处置器「${pendingDelete.name}」？`
            : `确认删除检测节点「${pendingDelete?.name ?? ''}」？`
        }
        description={
          pendingDelete?.kind === 'bouncer'
            ? '吊销后该防火墙或网关处置器的 API 密钥将立即失效，无法继续拉取新的封禁名单（可能导致失去自动拦截能力）。'
            : '删除后该日志检测节点将无法继续向本地 API 上报告警。'
        }
        actionLabel={pendingDelete?.kind === 'bouncer' ? '确认吊销' : '确认删除'}
        cancelLabel="取消"
        actionVariant="destructive"
        isActionLoading={deleting}
        onAction={async () => {
          if (!pendingDelete) return
          setDeleting(true)
          try {
            if (pendingDelete.kind === 'bouncer') {
              await handleDeleteBouncer(pendingDelete.name)
            } else {
              await handleDeleteMachine(pendingDelete.name)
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
