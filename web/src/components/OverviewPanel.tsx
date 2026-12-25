import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Layers,
  Server,
  Shield,
} from 'lucide-react'
import { Card } from '@astryxdesign/core/Card'
import { ClickableCard } from '@astryxdesign/core/ClickableCard'
import { Grid } from '@astryxdesign/core/Grid'
import { HStack } from '@astryxdesign/core/HStack'
import { VStack } from '@astryxdesign/core/VStack'
import { Heading } from '@astryxdesign/core/Heading'
import { Text } from '@astryxdesign/core/Text'
import { Badge } from '@astryxdesign/core/Badge'
import { StatusDot } from '@astryxdesign/core/StatusDot'
import { MetadataList, MetadataListItem } from '@astryxdesign/core/MetadataList'
import { ProgressBar } from '@astryxdesign/core/ProgressBar'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Center } from '@astryxdesign/core/Center'
import { Divider } from '@astryxdesign/core/Divider'
import { Icon } from '@astryxdesign/core/Icon'
import { Code } from '@astryxdesign/core/Code'

import type { OverviewResponse } from '../types'

interface Props {
  data: OverviewResponse | null
  loading: boolean
  onNavigate: (tab: 'security' | 'nodes' | 'hub' | 'geofw' | 'allowlists') => void
}

type StatRow = { name: string; count: number }

const STAT_COLUMNS: TableColumn<StatRow>[] = [
  {
    key: 'name',
    header: '名称',
    renderCell: (row) => <Code>{row.name}</Code>,
  },
  {
    key: 'count',
    header: '数量',
    align: 'end',
    renderCell: (row) => (
      <Text weight="semibold" hasTabularNumbers>
        {row.count.toLocaleString()}
      </Text>
    ),
  },
]

export function OverviewPanel({ data, loading, onNavigate }: Props) {
  if (loading && !data) {
    return (
      <Center minHeight={280}>
        <Spinner size="lg" label="正在加载安全引擎运行指标..." />
      </Center>
    )
  }

  if (!data) {
    return null
  }

  const {
    engine,
    kpis,
    timeline_24h,
    top_scenarios,
    decisions_by_type,
    decisions_by_origin,
    top_countries,
    geo_firewall,
  } = data

  const maxBucket = Math.max(1, ...timeline_24h.map((b) => b.count))
  const maxScenario = Math.max(1, ...top_scenarios.map((s) => s.count))
  const recentActiveBuckets = timeline_24h.filter((b) => b.count > 0)

  return (
    <VStack gap={6}>
      {/* KPI Headline Cards */}
      <Grid gap={4} columns={{ minWidth: 210, max: 5, repeat: 'fit' }}>
        <ClickableCard
          label="查看活跃封禁决策"
          padding={4}
          elevation="low"
          onClick={() => onNavigate('security')}
        >
          <VStack gap={2}>
            <HStack justify="between" vAlign="center">
              <Text type="supporting" color="secondary">
                当前活跃封禁 (Decisions)
              </Text>
              <Icon icon={Ban} color="error" size="sm" />
            </HStack>
            <Heading level={2}>
              <Text type="display-3" weight="bold" hasTabularNumbers>
                {kpis.active_decisions.toLocaleString()}
              </Text>
            </Heading>
            <Text type="supporting" color="secondary">
              点击管理封禁与手动拉黑
            </Text>
          </VStack>
        </ClickableCard>

        <ClickableCard
          label="查看 24 小时安全告警"
          padding={4}
          elevation="low"
          onClick={() => onNavigate('security')}
        >
          <VStack gap={2}>
            <HStack justify="between" vAlign="center">
              <Text type="supporting" color="secondary">
                24h 新增告警
              </Text>
              <Icon icon={AlertTriangle} color="warning" size="sm" />
            </HStack>
            <Heading level={2}>
              <Text type="display-3" weight="bold" hasTabularNumbers>
                {kpis.alerts_24h.toLocaleString()}
              </Text>
            </Heading>
            <Text type="supporting" color="secondary" hasTabularNumbers>
              历史累计告警: {kpis.total_alerts.toLocaleString()}
            </Text>
          </VStack>
        </ClickableCard>

        <ClickableCard
          label="查看处置组件 Bouncers"
          padding={4}
          elevation="low"
          onClick={() => onNavigate('nodes')}
        >
          <VStack gap={2}>
            <HStack justify="between" vAlign="center">
              <Text type="supporting" color="secondary">
                处置组件 (Bouncers)
              </Text>
              <Icon icon={Shield} color="success" size="sm" />
            </HStack>
            <HStack gap={1.5} vAlign="end">
              <Text type="display-3" weight="bold" hasTabularNumbers>
                {kpis.bouncers_active}
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                / {kpis.bouncers_total} 有效实例
              </Text>
            </HStack>
            <Text type="supporting" color="secondary">
              防火墙与网关拦截器
            </Text>
          </VStack>
        </ClickableCard>

        <ClickableCard
          label="查看检测节点 Machines"
          padding={4}
          elevation="low"
          onClick={() => onNavigate('nodes')}
        >
          <VStack gap={2}>
            <HStack justify="between" vAlign="center">
              <Text type="supporting" color="secondary">
                检测节点 (Machines)
              </Text>
              <Icon icon={Server} color="info" size="sm" />
            </HStack>
            <HStack gap={1.5} vAlign="end">
              <Text type="display-3" weight="bold" hasTabularNumbers>
                {kpis.machines_online}
              </Text>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                在线 / {kpis.machines_validated} 已审核
              </Text>
            </HStack>
            <Text type="supporting" color="secondary">
              实时心跳存活节点
            </Text>
          </VStack>
        </ClickableCard>

        <ClickableCard
          label="查看 Hub 规则市场"
          padding={4}
          elevation="low"
          onClick={() => onNavigate('hub')}
        >
          <VStack gap={2}>
            <HStack justify="between" vAlign="center">
              <Text type="supporting" color="secondary">
                已启用 Hub 规则
              </Text>
              <Icon icon={Layers} color="accent" size="sm" />
            </HStack>
            <Heading level={2}>
              <Text type="display-3" weight="bold" hasTabularNumbers>
                {kpis.hub_installed}
              </Text>
            </Heading>
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {kpis.hub_upgrades > 0
                ? `${kpis.hub_upgrades} 项规则可升级`
                : `白名单组: ${kpis.allowlists_total}`}
            </Text>
          </VStack>
        </ClickableCard>
      </Grid>

      {/* Engine Metadata Card */}
      <Card padding={5}>
        <VStack gap={4}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
            <Heading level={3}>安全引擎运行态元数据</Heading>
            <HStack gap={3} vAlign="center" wrap="wrap">
              <HStack gap={1.5} vAlign="center">
                <StatusDot
                  variant={engine.lapi_online ? 'success' : 'warning'}
                  isPulsing={engine.lapi_online}
                  label={engine.lapi_online ? 'LAPI 在线' : 'LAPI 离线'}
                />
                <Text type="supporting">
                  {engine.lapi_online ? 'LAPI 在线' : '直连数据库模式'}
                </Text>
              </HStack>
              <Badge
                variant={engine.capi_enrolled ? 'info' : 'neutral'}
                label={engine.capi_enrolled ? 'CAPI 社区情报已接入' : 'CAPI 未接入'}
              />
              {geo_firewall && (
                <Badge
                  variant={geo_firewall.active ? 'success' : 'neutral'}
                  label={
                    geo_firewall.active
                      ? `境外防护已开启 · 拦截 ${(geo_firewall.input_dropped_packets + geo_firewall.forward_dropped_packets).toLocaleString()} 包`
                      : '境外防护未开启'
                  }
                />
              )}
            </HStack>
          </HStack>

          <Divider />

          <MetadataList columns="multi">
            <MetadataListItem label="引擎版本">
              <Code>{engine.version}</Code>
            </MetadataListItem>
            <MetadataListItem label="操作系统 / 架构">
              <Code>
                {engine.os}/{engine.arch}
              </Code>
            </MetadataListItem>
            <MetadataListItem label="数据库驱动">
              <Code>{engine.db_type}</Code>
            </MetadataListItem>
            <MetadataListItem label="Local API 地址">
              <Code>{engine.lapi_url || '-'}</Code>
            </MetadataListItem>
            <MetadataListItem label="主配置文件">
              <Code>{engine.config_file}</Code>
            </MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      {/* 24h Hourly Alerts + Top Scenarios */}
      <Grid gap={5} columns={{ minWidth: 340, max: 2, repeat: 'fit' }}>
        <Card padding={5}>
          <VStack gap={4}>
            <HStack justify="between" vAlign="center">
              <VStack gap={0.5}>
                <Heading level={3}>近 24 小时告警分布 (UTC)</Heading>
                <Text type="supporting" color="secondary">
                  按小时统计数据库中新增的安全告警条数
                </Text>
              </VStack>
              <Badge
                variant="neutral"
                label={`峰值 ${kpis.alerts_24h === 0 ? 0 : maxBucket} / h`}
              />
            </HStack>

            {recentActiveBuckets.length === 0 ? (
              <EmptyState
                isCompact
                icon={<Icon icon={CheckCircle2} color="success" size="lg" />}
                title="近 24 小时零安全告警"
                description="系统运行平稳，未检测到触发阈值的恶意行为。"
              />
            ) : (
              <VStack gap={2}>
                {timeline_24h
                  .filter((b) => b.count > 0)
                  .slice(-8)
                  .map((bucket) => (
                    <VStack key={bucket.bucket} gap={1}>
                      <HStack justify="between" vAlign="center">
                        <Code>{bucket.bucket} UTC</Code>
                        <Text type="supporting" weight="semibold" hasTabularNumbers>
                          {bucket.count} 条
                        </Text>
                      </HStack>
                      <ProgressBar
                        label={`${bucket.bucket} 告警数`}
                        isLabelHidden
                        value={bucket.count}
                        max={maxBucket}
                        variant="warning"
                      />
                    </VStack>
                  ))}
              </VStack>
            )}
          </VStack>
        </Card>

        <Card padding={5}>
          <VStack gap={4}>
            <VStack gap={0.5}>
              <Heading level={3}>活跃封禁场景排行</Heading>
              <Text type="supporting" color="secondary">
                按触发规则统计当前未过期的拦截决策数量
              </Text>
            </VStack>

            {top_scenarios.length === 0 ? (
              <EmptyState
                isCompact
                icon={<Icon icon={CheckCircle2} color="success" size="lg" />}
                title="暂无活跃封禁记录"
                description="当攻击者触发 SSH 爆破或端口扫描等规则时，排行将在此实时呈现。"
              />
            ) : (
              <VStack gap={3}>
                {top_scenarios.map((sc) => (
                  <VStack key={sc.name} gap={1}>
                    <HStack justify="between" vAlign="center" gap={2}>
                      <Text type="code" maxLines={1}>
                        {sc.name}
                      </Text>
                      <Text type="supporting" weight="semibold" hasTabularNumbers>
                        {sc.count.toLocaleString()}
                      </Text>
                    </HStack>
                    <ProgressBar
                      label={sc.name}
                      isLabelHidden
                      value={sc.count}
                      max={maxScenario}
                      variant="accent"
                    />
                  </VStack>
                ))}
              </VStack>
            )}
          </VStack>
        </Card>
      </Grid>

      {/* Three Breakdown Tables */}
      <Grid gap={5} columns={{ minWidth: 280, max: 3, repeat: 'fit' }}>
        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={4}>处置动作类型 (Action)</Heading>
            <Table
              data={decisions_by_type}
              columns={STAT_COLUMNS}
              idKey="name"
              density="compact"
              emptyState={<EmptyState title="暂无动作分布" isCompact />}
            />
          </VStack>
        </Card>

        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={4}>决策来源分布 (Origin)</Heading>
            <Table
              data={decisions_by_origin}
              columns={STAT_COLUMNS}
              idKey="name"
              density="compact"
              emptyState={<EmptyState title="暂无来源分布" isCompact />}
            />
          </VStack>
        </Card>

        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={4}>攻击源国家/地区 (GeoIP)</Heading>
            <Table
              data={top_countries}
              columns={STAT_COLUMNS}
              idKey="name"
              density="compact"
              emptyState={<EmptyState title="暂无地区统计" isCompact />}
            />
          </VStack>
        </Card>
      </Grid>
    </VStack>
  )
}
