import { useCallback, useEffect, useState } from 'react'
import {
  Plus,
  Search,
  Trash2,
} from 'lucide-react'
import { AlertDialog } from '@astryxdesign/core/AlertDialog'
import { Card } from '@astryxdesign/core/Card'
import { Grid } from '@astryxdesign/core/Grid'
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
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Code } from '@astryxdesign/core/Code'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { Divider } from '@astryxdesign/core/Divider'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Center } from '@astryxdesign/core/Center'
import { Icon } from '@astryxdesign/core/Icon'

import { api } from '../api'
import type { AcquisitionsResponse, AllowlistEntry, AllowlistGroup } from '../types'

interface Props {
  onDataChanged: () => void
}

export function AllowlistConfigPanel({ onDataChanged }: Props) {
  const [subTab, setSubTab] = useState<'allowlists' | 'acquisitions'>('allowlists')

  const [allowlists, setAllowlists] = useState<AllowlistGroup[]>([])
  const [acquisitions, setAcquisitions] = useState<AcquisitionsResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [infoMsg, setInfoMsg] = useState<string | null>(null)

  // New Allowlist Group
  const [newListName, setNewListName] = useState('')
  const [newListDesc, setNewListDesc] = useState('')
  const [creatingList, setCreatingList] = useState(false)

  // Add Item to Allowlist
  const [selectedList, setSelectedList] = useState('')
  const [itemValues, setItemValues] = useState('')
  const [itemExp, setItemExp] = useState('')
  const [itemComment, setItemComment] = useState('')
  const [addingItems, setAddingItems] = useState(false)

  // IP Check Tester
  const [checkIp, setCheckIp] = useState('')
  const [checkingIp, setCheckingIp] = useState(false)
  const [checkResult, setCheckResult] = useState<{
    value: string
    allowlisted: boolean
    reason: string
  } | null>(null)

  const [pendingDelete, setPendingDelete] = useState<
    | { kind: 'group'; name: string }
    | { kind: 'item'; listName: string; value: string }
    | null
  >(null)
  const [deleting, setDeleting] = useState(false)

  const loadAllowlists = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const lists = await api.listAllowlists()
      setAllowlists(lists)
      if (lists.length > 0 && !selectedList) {
        const editable = lists.find((l) => !l.console_managed)
        if (editable) setSelectedList(editable.name)
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '加载白名单失败')
    } finally {
      setLoading(false)
    }
  }, [selectedList])

  const loadAcquisitions = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const res = await api.getAcquisitions()
      setAcquisitions(res)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '读取采集配置失败')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (subTab === 'allowlists') {
      void loadAllowlists()
    } else {
      void loadAcquisitions()
    }
  }, [subTab, loadAllowlists, loadAcquisitions])

  const handleCreateList = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newListName.trim()) return
    setCreatingList(true)
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const res = await api.createAllowlist({
        name: newListName.trim(),
        description: newListDesc.trim() || 'Created from crowdsec-ui',
      })
      setNewListName('')
      setNewListDesc('')
      setSelectedList(res.name)
      await loadAllowlists()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '创建白名单组失败')
    } finally {
      setCreatingList(false)
    }
  }

  const handleDeleteList = async (name: string) => {
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      await api.deleteAllowlist(name)
      if (selectedList === name) setSelectedList('')
      await loadAllowlists()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '删除白名单失败')
    }
  }

  const handleAddItems = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedList || !itemValues.trim()) return
    const values = itemValues
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (values.length === 0) return

    setAddingItems(true)
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      const res = await api.addAllowlistItems(selectedList, {
        values,
        expiration: itemExp.trim(),
        comment: itemComment.trim(),
      })
      setItemValues('')
      setItemComment('')
      setItemExp('')
      setInfoMsg(
        `成功写入 ${res.added} 条记录` +
          (res.decisions_expired > 0
            ? `，并自动解除了 ${res.decisions_expired} 条冲突的活跃封禁`
            : ''),
      )
      await loadAllowlists()
      onDataChanged()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '添加白名单条目失败')
    } finally {
      setAddingItems(false)
    }
  }

  const handleRemoveItem = async (listName: string, value: string) => {
    setErrorMsg(null)
    setInfoMsg(null)
    try {
      await api.removeAllowlistItems(listName, [value])
      await loadAllowlists()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '移除白名单条目失败')
    }
  }

  const handleCheckIp = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!checkIp.trim()) return
    setCheckingIp(true)
    setErrorMsg(null)
    try {
      const res = await api.checkAllowlist(checkIp.trim())
      setCheckResult(res)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '检测 IP 失败')
    } finally {
      setCheckingIp(false)
    }
  }

  const editableOptions = allowlists
    .filter((l) => !l.console_managed)
    .map((l) => ({ value: l.name, label: l.name }))

  const buildEntryColumns = (
    listName: string,
    readOnly: boolean,
  ): TableColumn<AllowlistEntry>[] => [
    {
      key: 'value',
      header: '受信任 IP / CIDR',
      renderCell: (it) => <Code>{it.value}</Code>,
    },
    {
      key: 'description',
      header: '备注说明',
      renderCell: (it) => (
        <Text type="supporting" color="secondary">
          {it.description || '-'}
        </Text>
      ),
    },
    {
      key: 'expiration',
      header: '有效期',
      width: { type: 'pixel', value: 190 },
      renderCell: (it) =>
        it.expiration ? (
          <Text type="supporting" hasTabularNumbers>
            至 {new Date(it.expiration).toLocaleString()}
          </Text>
        ) : (
          <Badge variant="success" label="永久有效" />
        ),
    },
    {
      key: 'actions',
      header: '操作',
      align: 'end',
      width: { type: 'pixel', value: 90 },
      renderCell: (it) =>
        readOnly ? null : (
          <IconButton
            size="sm"
            variant="destructive"
            label={`移除 ${it.value}`}
            tooltip="从白名单移除"
            icon={<Icon icon={Trash2} size="sm" />}
            onClick={() => setPendingDelete({ kind: 'item', listName, value: it.value })}
          />
        ),
    },
  ]

  return (
    <VStack gap={5}>
      <TabList
        value={subTab}
        onChange={(v) => setSubTab(v as 'allowlists' | 'acquisitions')}
        hasDivider
      >
        <Tab value="allowlists" label="全局白名单管理 (Allowlists)" />
        <Tab value="acquisitions" label="日志采集与目录配置 (Acquisitions)" />
      </TabList>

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

      {infoMsg && (
        <Banner
          status="success"
          title="白名单已更新"
          description={infoMsg}
          isDismissable
          onDismiss={() => setInfoMsg(null)}
          collapsible={false}
        />
      )}

      {subTab === 'allowlists' ? (
        <VStack gap={5}>
          {/* IP Tester + Create Allowlist Group */}
          <Grid gap={5} columns={{ minWidth: 340, max: 2, repeat: 'fit' }}>
            <Card padding={5}>
              <VStack gap={3}>
                <VStack gap={0.5}>
                  <Heading level={4}>IP 放行命中校验</Heading>
                  <Text type="supporting" color="secondary">
                    输入任意 IPv4 / IPv6 地址，实时测试其是否受到当前白名单保护
                  </Text>
                </VStack>

                <form onSubmit={(e) => void handleCheckIp(e)}>
                  <HStack gap={2} vAlign="end">
                    <TextInput
                      label="待测试 IP"
                      isLabelHidden
                      value={checkIp}
                      onChange={(v) => setCheckIp(v)}
                      placeholder="例如 112.0.156.166 或 192.168.1.10"
                      width="100%"
                    />
                    <Button
                      type="submit"
                      variant="secondary"
                      icon={<Icon icon={Search} size="sm" />}
                      label="立即校验"
                      isLoading={checkingIp}
                    />
                  </HStack>
                </form>

                {checkResult && (
                  <Banner
                    status={checkResult.allowlisted ? 'success' : 'info'}
                    title={
                      checkResult.allowlisted
                        ? `${checkResult.value} 已命中白名单保护`
                        : `${checkResult.value} 未在白名单中`
                    }
                    description={
                      checkResult.allowlisted
                        ? `匹配规则: ${checkResult.reason}`
                        : '该地址若触发异常行为将被正常记录和封禁。'
                    }
                    collapsible={false}
                  />
                )}
              </VStack>
            </Card>

            <Card padding={5}>
              <VStack gap={3}>
                <VStack gap={0.5}>
                  <Heading level={4}>新建白名单分组</Heading>
                  <Text type="supporting" color="secondary">
                    按运维出口、办公网或合作方节点组织受信任 IP 列表
                  </Text>
                </VStack>

                <form onSubmit={(e) => void handleCreateList(e)}>
                  <VStack gap={3}>
                    <HStack gap={2} wrap="wrap">
                      <TextInput
                        label="分组名称"
                        isLabelHidden
                        value={newListName}
                        onChange={(v) => setNewListName(v)}
                        placeholder="分组名 (如 office-ips)"
                        width={180}
                      />
                      <TextInput
                        label="用途说明"
                        isLabelHidden
                        value={newListDesc}
                        onChange={(v) => setNewListDesc(v)}
                        placeholder="备注说明 (可选)"
                        width={220}
                      />
                      <Button
                        type="submit"
                        variant="primary"
                        icon={<Icon icon={Plus} size="sm" />}
                        label="创建分组"
                        isLoading={creatingList}
                      />
                    </HStack>
                  </VStack>
                </form>
              </VStack>
            </Card>
          </Grid>

          {/* Batch Add Allowlist Entries */}
          {editableOptions.length > 0 && (
            <Card padding={5}>
              <VStack gap={3}>
                <VStack gap={0.5}>
                  <Heading level={4}>添加受信任 IP / CIDR 条目</Heading>
                  <Text type="supporting" color="secondary">
                    支持一次粘贴多个逗号或空格分隔的 IP/网段；写入后将自动解除匹配的活跃封禁决策
                  </Text>
                </VStack>

                <form onSubmit={(e) => void handleAddItems(e)}>
                  <HStack gap={3} vAlign="end" wrap="wrap">
                    <Selector
                      label="目标白名单组"
                      options={editableOptions}
                      value={selectedList}
                      onChange={(v) => setSelectedList(v ?? '')}
                      width={200}
                    />
                    <TextInput
                      label="IP 或 CIDR 列表"
                      value={itemValues}
                      onChange={(v) => setItemValues(v)}
                      placeholder="10.0.0.0/8, 203.0.113.5"
                      isRequired
                      width={280}
                    />
                    <TextInput
                      label="过期时长 (可选)"
                      value={itemExp}
                      onChange={(v) => setItemExp(v)}
                      placeholder="留空永久，或填 24h"
                      width={160}
                    />
                    <TextInput
                      label="备注说明 (可选)"
                      value={itemComment}
                      onChange={(v) => setItemComment(v)}
                      placeholder="如 运维跳板机"
                      width={180}
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      icon={<Icon icon={Plus} size="sm" />}
                      label="写入白名单"
                      isLoading={addingItems}
                    />
                  </HStack>
                </form>
              </VStack>
            </Card>
          )}

          {/* Allowlist Groups */}
          {loading && allowlists.length === 0 ? (
            <Center minHeight={160}>
              <Spinner label="正在加载白名单配置..." />
            </Center>
          ) : allowlists.length === 0 ? (
            <Card padding={6}>
              <EmptyState
                title="尚未创建任何白名单分组"
                description="可在上方新建分组并添加你的固定运维公网 IP，避免调试时误封。"
              />
            </Card>
          ) : (
            <VStack gap={4}>
              {allowlists.map((al) => (
                <Card key={al.id} padding={5}>
                  <VStack gap={4}>
                    <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
                      <VStack gap={0.5}>
                        <HStack gap={2} vAlign="center">
                          <Heading level={4}>{al.name}</Heading>
                          <Badge variant="neutral" label={`${al.items.length} 条记录`} />
                          {al.console_managed && (
                            <Badge variant="info" label="Console 云端托管" />
                          )}
                        </HStack>
                        {al.description && (
                          <Text type="supporting" color="secondary">
                            {al.description}
                          </Text>
                        )}
                      </VStack>

                      {!al.console_managed && (
                        <Button
                          size="sm"
                          variant="destructive"
                          icon={<Icon icon={Trash2} size="xsm" />}
                          label="删除整组"
                          onClick={() => setPendingDelete({ kind: 'group', name: al.name })}
                        />
                      )}
                    </HStack>

                    <Divider />

                    <Table
                      data={al.items}
                      columns={buildEntryColumns(al.name, al.console_managed)}
                      idKey="value"
                      density="compact"
                      emptyState={
                        <EmptyState title="该白名单组暂无条目" isCompact />
                      }
                    />
                  </VStack>
                </Card>
              ))}
            </VStack>
          )}
        </VStack>
      ) : (
        <VStack gap={5}>
          {acquisitions && (
            <Card padding={5}>
              <VStack gap={4}>
                <Heading level={3}>引擎核心目录配置</Heading>
                <Divider />
                <MetadataList columns={2}>
                  <MetadataListItem label="主配置文件">
                    <Code>{acquisitions.config_file}</Code>
                  </MetadataListItem>
                  <MetadataListItem label="配置根目录 (config_dir)">
                    <Code>{acquisitions.paths.config_dir || '-'}</Code>
                  </MetadataListItem>
                  <MetadataListItem label="数据与 GeoIP 目录 (data_dir)">
                    <Code>{acquisitions.paths.data_dir || '-'}</Code>
                  </MetadataListItem>
                  <MetadataListItem label="Hub 本地目录 (hub_dir)">
                    <Code>{acquisitions.paths.hub_dir || '-'}</Code>
                  </MetadataListItem>
                </MetadataList>
              </VStack>
            </Card>
          )}

          {loading && !acquisitions ? (
            <Center minHeight={160}>
              <Spinner label="正在读取采集配置文件..." />
            </Center>
          ) : !acquisitions || acquisitions.files.length === 0 ? (
            <Card padding={6}>
              <EmptyState
                title="未检测到采集配置文件"
                description="尚未发现 acquis.yaml 或 acquis.d/*.yaml 数据源定义。"
              />
            </Card>
          ) : (
            <VStack gap={4}>
              {acquisitions.files.map((file) => (
                <Card key={file.path} padding={5}>
                  <VStack gap={3}>
                    <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
                      <Code>{file.path}</Code>
                      <Badge variant="info" label={`${file.blocks.length} 个采集块`} />
                    </HStack>

                    <CodeBlock
                      language="yaml"
                      title={file.path}
                      hasLineNumbers
                      width="100%"
                      code={file.raw}
                    />
                  </VStack>
                </Card>
              ))}
            </VStack>
          )}
        </VStack>
      )}

      <AlertDialog
        isOpen={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open && !deleting) setPendingDelete(null)
        }}
        title={
          pendingDelete?.kind === 'group'
            ? `确认删除白名单组「${pendingDelete.name}」？`
            : `确认从白名单「${pendingDelete?.listName ?? ''}」移除「${pendingDelete?.value ?? ''}」？`
        }
        description={
          pendingDelete?.kind === 'group'
            ? '删除整组将同时清空组内全部受信任 IP/CIDR 条目，这些地址后续若触发规则将被正常拦截。'
            : '移除后该 IP/CIDR 将不再受此白名单组保护。'
        }
        actionLabel="确认删除"
        cancelLabel="取消"
        actionVariant="destructive"
        isActionLoading={deleting}
        onAction={async () => {
          if (!pendingDelete) return
          setDeleting(true)
          try {
            if (pendingDelete.kind === 'group') {
              await handleDeleteList(pendingDelete.name)
            } else {
              await handleRemoveItem(pendingDelete.listName, pendingDelete.value)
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
