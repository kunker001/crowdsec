export interface OverviewResponse {
  engine: {
    version: string
    os: string
    arch: string
    db_type: string
    config_file: string
    lapi_url: string
    lapi_online: boolean
    capi_enrolled: boolean
    global_simulation: boolean
  }
  kpis: {
    active_decisions: number
    total_alerts: number
    alerts_24h: number
    bouncers_total: number
    bouncers_active: number
    machines_total: number
    machines_validated: number
    machines_online: number
    allowlists_total: number
    hub_installed: number
    hub_upgrades: number
  }
  timeline_24h: { bucket: string; count: number }[]
  top_scenarios: { name: string; count: number }[]
  decisions_by_type: { name: string; count: number }[]
  decisions_by_origin: { name: string; count: number }[]
  top_countries: { name: string; count: number }[]
  geo_firewall?: GeoFirewallSummary
}

export interface GeoFirewallSummary {
  supported: boolean
  enabled: boolean
  active: boolean
  cidr_count: number
  allowlist_count: number
  input_dropped_packets: number
  forward_dropped_packets: number
  last_updated_at: string
}

export interface GeoFirewallStats {
  input_dropped_packets: number
  input_dropped_bytes: number
  forward_dropped_packets: number
  forward_dropped_bytes: number
}

export interface GeoFirewallStatus {
  supported: boolean
  unsupported_reason?: string
  enabled: boolean
  active: boolean
  wan_interface: string
  detected_wan_interface: string
  effective_wan_interface: string
  cidr_count: number
  allowlist: string[]
  auto_update: boolean
  update_interval_hours: number
  primary_url: string
  fallback_url: string
  last_updated_at: string
  next_update_at: string
  last_error: string
  stats: GeoFirewallStats
  client_ip: string
  legacy_service_detected: boolean
  state_dir: string
}

export type DecisionItem = {
  id: number
  uuid: string
  scope: string
  value: string
  type: string
  scenario: string
  origin: string
  simulated: boolean
  until: string
  remaining: string
  alert_id?: number
  country?: string
  as_name?: string
}

export interface AlertSource {
  scope?: string
  value?: string
  ip?: string
  range?: string
  as_number?: string
  as_name?: string
  cn?: string
  latitude?: number
  longitude?: number
}

export interface AlertDecision {
  id: number
  duration?: string
  scenario?: string
  type?: string
  scope?: string
  value?: string
  origin?: string
  simulated?: boolean
}

export interface AlertEvent {
  timestamp?: string
  meta?: { key: string; value: string }[]
}

export type AlertItem = {
  id: number
  uuid: string
  machine_id: string
  created_at: string
  scenario?: string
  scenario_version?: string
  message?: string
  events_count?: number
  start_at?: string
  stop_at?: string
  capacity?: number
  leakspeed?: string
  simulated?: boolean
  remediation?: boolean
  kind?: string
  source?: AlertSource
  decisions?: AlertDecision[]
  events?: AlertEvent[]
  meta?: { key: string; value: string }[]
}

export type BouncerItem = {
  id: number
  name: string
  ip_address: string
  revoked: boolean
  last_pull: string
  type: string
  version: string
  os: string
  auth_type: string
  auto_created: boolean
  created_at: string
}

export type MachineItem = {
  id: number
  machine_id: string
  ip_address: string
  is_validated: boolean
  is_active: boolean
  last_heartbeat: string
  heartbeat_age: string
  version: string
  os: string
  auth_type: string
  features: string[]
  datasources: Record<string, number>
  updated_at: string
  created_at: string
}

export type HubItem = {
  type: string
  name: string
  stage?: string
  description: string
  version: string
  local_version?: string
  local_path?: string
  installed: boolean
  downloaded: boolean
  up_to_date: boolean
  tainted: boolean
  local: boolean
  simulated: boolean
  belongs_to_collections?: string[]
}

export interface HubListResponse {
  items: HubItem[]
  item_types: string[]
  counts_by_type: Record<string, number>
  installed_by_type: Record<string, number>
  warnings?: string[]
}

export interface SimulationStatus {
  simulation: boolean
  exclusions: string[]
  file_path: string
}

export type AllowlistEntry = {
  value: string
  description: string
  expiration: string
  created_at: string
}

export interface AllowlistGroup {
  id: number
  name: string
  description: string
  console_managed: boolean
  created_at: string
  updated_at: string
  items: AllowlistEntry[]
}

export interface AcquisitionFile {
  path: string
  raw: string
  blocks: Record<string, unknown>[]
}

export interface AcquisitionsResponse {
  files: AcquisitionFile[]
  config_file: string
  paths: {
    config_dir?: string
    data_dir?: string
    hub_dir?: string
    simulation_path?: string
  }
}
