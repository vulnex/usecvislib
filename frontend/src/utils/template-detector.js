/**
 * VULNEX -Universal Security Visualization Library-
 *
 * File: template-detector.js
 * Author: Claude Code
 * Created: 2026-01-01
 * Version: 0.4.1
 * License: Apache-2.0
 * Copyright (c) 2025 VULNEX. All rights reserved.
 * https://www.vulnex.com
 *
 * Template type detection utility
 * Detects whether a configuration file is for Attack Trees, Attack Graphs, or Threat Models
 */

import { parse as parseToml } from 'smol-toml'
import yaml from 'js-yaml'

/**
 * Template types
 */
export const TemplateType = {
  ATTACK_TREE: 'attack-tree',
  ATTACK_GRAPH: 'attack-graph',
  THREAT_MODEL: 'threat-model',
  CUSTOM_DIAGRAM: 'custom-diagram',
  PRIVILEGE_GRADIENT: 'privilege-gradient',
  COMPONENT_DIAGRAM: 'component-diagram',
  DEPENDENCY_GRAPH: 'dependency-graph',
  KILL_CHAIN: 'kill-chain',
  TIMELINE: 'timeline',
  VULN_TREE: 'vuln-tree',
  MATRIX: 'matrix',
  CONTROL_FLOW: 'control-flow',
  TREND: 'trend',
  UNKNOWN: 'unknown'
}

/**
 * Human-readable names for template types
 */
export const TemplateTypeNames = {
  [TemplateType.ATTACK_TREE]: 'Attack Tree',
  [TemplateType.ATTACK_GRAPH]: 'Attack Graph',
  [TemplateType.THREAT_MODEL]: 'Threat Model',
  [TemplateType.CUSTOM_DIAGRAM]: 'Custom Diagram',
  [TemplateType.PRIVILEGE_GRADIENT]: 'Privilege Gradient',
  [TemplateType.COMPONENT_DIAGRAM]: 'Component Diagram',
  [TemplateType.DEPENDENCY_GRAPH]: 'Dependency Graph',
  [TemplateType.KILL_CHAIN]: 'Kill Chain',
  [TemplateType.TIMELINE]: 'Incident Timeline',
  [TemplateType.VULN_TREE]: 'Vulnerability Tree',
  [TemplateType.MATRIX]: 'Matrix / Scorecard',
  [TemplateType.CONTROL_FLOW]: 'Control Flow Graph',
  [TemplateType.TREND]: 'Trend Chart',
  [TemplateType.UNKNOWN]: 'Unknown'
}

/**
 * Panel names that correspond to each template type
 */
export const TemplateTypePanels = {
  [TemplateType.ATTACK_TREE]: 'Attack Trees',
  [TemplateType.ATTACK_GRAPH]: 'Attack Graphs',
  [TemplateType.THREAT_MODEL]: 'Threat Models',
  [TemplateType.CUSTOM_DIAGRAM]: 'Custom Diagrams',
  [TemplateType.PRIVILEGE_GRADIENT]: 'Privilege Gradient',
  [TemplateType.COMPONENT_DIAGRAM]: 'Architecture',
  [TemplateType.DEPENDENCY_GRAPH]: 'Architecture',
  [TemplateType.KILL_CHAIN]: 'Kill Chain',
  [TemplateType.TIMELINE]: 'Timeline',
  [TemplateType.VULN_TREE]: 'Vuln Tree',
  [TemplateType.MATRIX]: 'Matrix',
  [TemplateType.CONTROL_FLOW]: 'Control Flow',
  [TemplateType.TREND]: 'Trend',
  [TemplateType.UNKNOWN]: null
}

/**
 * Parse content based on format
 * @param {string} content - Raw content string
 * @param {string} format - Format: 'toml', 'json', or 'yaml'
 * @returns {object|null} Parsed object or null if parsing fails
 */
export function parseContent(content, format) {
  try {
    switch (format) {
      case 'json':
        return JSON.parse(content)
      case 'yaml':
        return yaml.load(content)
      case 'toml':
      default:
        return parseToml(content)
    }
  } catch (e) {
    return null
  }
}

/**
 * Detect format from content
 * @param {string} content - Raw content string
 * @returns {'toml' | 'json' | 'yaml'}
 */
function detectFormat(content) {
  const trimmed = content.trim()

  // JSON starts with { or [
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      JSON.parse(content)
      return 'json'
    } catch (e) {
      // Not valid JSON
    }
  }

  // Check for YAML indicators (but not TOML)
  if (trimmed.startsWith('---') || /^[\w]+:\s*$/m.test(content)) {
    try {
      yaml.load(content)
      return 'yaml'
    } catch (e) {
      // Not valid YAML
    }
  }

  // Default to TOML
  return 'toml'
}

/**
 * Check if object has Attack Tree structure
 * Attack Trees have: [tree] with root, [nodes], [edges]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isKillChain(obj) {
  // Kill chains have a [killchain] section and a [techniques] table
  return Boolean(obj.killchain && obj.techniques)
}

function isTimeline(obj) {
  // Incident timelines have an [incident] section and an events list
  return Boolean(obj.incident && Array.isArray(obj.events))
}

function isMatrix(obj) {
  // Matrices have a [matrix] table and a rows list
  return Boolean(obj.matrix && typeof obj.matrix === 'object' && !Array.isArray(obj.matrix) && Array.isArray(obj.rows))
}

function isControlFlow(obj) {
  // Control flow graphs have a [cfg] table and a functions list (or table)
  return Boolean(obj.cfg && typeof obj.cfg === 'object' && !Array.isArray(obj.cfg) && obj.functions && typeof obj.functions === 'object')
}

function isTrend(obj) {
  // Trend charts have a [trend] table and a series (or tidy rows) list
  return Boolean(
    obj.trend && typeof obj.trend === 'object' && !Array.isArray(obj.trend) && (Array.isArray(obj.series) || Array.isArray(obj.rows))
  )
}

function isVulnTree(obj) {
  // Vulnerability trees have a [dependencies] table (object of packages)
  if (!obj.dependencies || typeof obj.dependencies !== 'object' || Array.isArray(obj.dependencies)) {
    return false
  }
  // Distinguish from other formats: dep entries look like packages
  // (have a name/version or nested dependencies/vulnerabilities)
  return Object.values(obj.dependencies).some(
    (d) => d && typeof d === 'object' && ('version' in d || 'vulnerabilities' in d || 'dependencies' in d || 'name' in d)
  )
}

function isAttackTree(obj) {
  // Must have tree section with root
  if (obj.tree && obj.tree.root) {
    return true
  }

  // Or have nodes and edges at root level with tree-like structure
  if (obj.nodes && obj.edges && !obj.graph && !obj.model && !obj.diagram) {
    return true
  }

  return false
}

/**
 * Check if object has Attack Graph structure
 * Attack Graphs have: [graph], [[hosts]], [[vulnerabilities]], [[exploits]]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isAttackGraph(obj) {
  // Must have graph section
  if (obj.graph) {
    // And typically has hosts, vulnerabilities, or exploits
    if (obj.hosts || obj.vulnerabilities || obj.exploits) {
      return true
    }
    // Or graph section with network-related fields
    if (obj.graph.name || obj.graph.title) {
      // Check for host/vulnerability arrays
      if (Array.isArray(obj.hosts) || Array.isArray(obj.vulnerabilities)) {
        return true
      }
    }
  }

  // Check for hosts array with zone/type fields (attack graph specific)
  if (Array.isArray(obj.hosts)) {
    const hasHostFields = obj.hosts.some(h => h.zone || h.host_type || h.services)
    if (hasHostFields) {
      return true
    }
  }

  return false
}

/**
 * Check if object has Threat Model structure
 * Threat Models have: [model], [processes.*], [externals.*], [datastores.*], [dataflows.*]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isThreatModel(obj) {
  // Must have model section
  if (obj.model) {
    return true
  }

  // Or have DFD-specific sections
  if (obj.processes || obj.externals || obj.datastores || obj.dataflows) {
    return true
  }

  // Check for boundaries (trust boundaries)
  if (obj.boundaries) {
    return true
  }

  return false
}

/**
 * Check if object has Custom Diagram structure
 * Custom Diagrams have: [diagram], [schema]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isCustomDiagram(obj) {
  // Must have diagram section
  if (obj.diagram) {
    // And typically has schema or nodes with custom shapes
    if (obj.schema || obj.diagram.layout || obj.diagram.style) {
      return true
    }
  }

  return false
}

/**
 * Check if object has Component Diagram structure
 * Component Diagrams have: layers[] with components[], connections[]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isComponentDiagram(obj) {
  if (Array.isArray(obj.layers) && obj.layers.length > 0) {
    const hasComponents = obj.layers.some(l => Array.isArray(l.components) && l.components.length > 0)
    if (hasComponents && Array.isArray(obj.connections)) {
      return true
    }
  }
  return false
}

/**
 * Check if object has Dependency Graph structure
 * Dependency Graphs have: modules[], dependencies[]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isDependencyGraph(obj) {
  if (Array.isArray(obj.modules) && Array.isArray(obj.dependencies)) {
    const hasModuleFields = obj.modules.some(m => m.id || m.name || m.group)
    if (hasModuleFields) {
      return true
    }
  }
  return false
}

/**
 * Check if object has Privilege Gradient structure
 * Privilege Gradients have: [gradient], [[zones]], [[components]], [[influences]]
 * @param {object} obj - Parsed configuration object
 * @returns {boolean}
 */
function isPrivilegeGradient(obj) {
  if (obj.gradient) {
    if (obj.zones || obj.components || obj.influences) {
      return true
    }
  }
  return false
}

/**
 * Detect template type from content
 * @param {string} content - Raw configuration content (TOML, JSON, or YAML)
 * @param {string} [format] - Optional format hint ('toml', 'json', 'yaml')
 * @returns {{type: string, confidence: 'high' | 'medium' | 'low', detectedFormat: string}}
 */
export function detectTemplateType(content, format = null) {
  if (!content || typeof content !== 'string') {
    return { type: TemplateType.UNKNOWN, confidence: 'low', detectedFormat: 'unknown' }
  }

  // Detect format if not provided
  const detectedFormat = format || detectFormat(content)

  // Parse the content
  const obj = parseContent(content, detectedFormat)

  if (!obj) {
    return { type: TemplateType.UNKNOWN, confidence: 'low', detectedFormat }
  }

  // Check each type in order of specificity
  // Component Diagram is very specific (has layers[] with components[], connections[])
  if (isComponentDiagram(obj)) {
    return { type: TemplateType.COMPONENT_DIAGRAM, confidence: 'high', detectedFormat }
  }

  // Dependency Graph is very specific (has modules[], dependencies[])
  if (isDependencyGraph(obj)) {
    return { type: TemplateType.DEPENDENCY_GRAPH, confidence: 'high', detectedFormat }
  }

  // Privilege Gradient is very specific (has gradient, zones, components)
  if (isPrivilegeGradient(obj)) {
    return { type: TemplateType.PRIVILEGE_GRADIENT, confidence: 'high', detectedFormat }
  }

  // Kill Chain is very specific (has killchain + techniques)
  if (isKillChain(obj)) {
    return { type: TemplateType.KILL_CHAIN, confidence: 'high', detectedFormat }
  }

  // Incident Timeline is very specific (has incident + events[])
  if (isTimeline(obj)) {
    return { type: TemplateType.TIMELINE, confidence: 'high', detectedFormat }
  }

  // Matrix is very specific (has a [matrix] table + rows[])
  if (isMatrix(obj)) {
    return { type: TemplateType.MATRIX, confidence: 'high', detectedFormat }
  }

  // Control flow graph is very specific (has a [cfg] table + functions)
  if (isControlFlow(obj)) {
    return { type: TemplateType.CONTROL_FLOW, confidence: 'high', detectedFormat }
  }

  // Trend chart is very specific (has a [trend] table + series[] or rows[])
  if (isTrend(obj)) {
    return { type: TemplateType.TREND, confidence: 'high', detectedFormat }
  }

  // Vulnerability Tree is very specific (has a [dependencies] package table)
  if (isVulnTree(obj)) {
    return { type: TemplateType.VULN_TREE, confidence: 'high', detectedFormat }
  }

  // Attack Graph is most specific (has unique fields like hosts, vulnerabilities)
  if (isAttackGraph(obj)) {
    return { type: TemplateType.ATTACK_GRAPH, confidence: 'high', detectedFormat }
  }

  // Threat Model is next (has model, processes, dataflows)
  if (isThreatModel(obj)) {
    return { type: TemplateType.THREAT_MODEL, confidence: 'high', detectedFormat }
  }

  // Custom Diagram (has diagram with schema)
  if (isCustomDiagram(obj)) {
    return { type: TemplateType.CUSTOM_DIAGRAM, confidence: 'high', detectedFormat }
  }

  // Attack Tree is most generic (tree with nodes/edges)
  if (isAttackTree(obj)) {
    return { type: TemplateType.ATTACK_TREE, confidence: 'high', detectedFormat }
  }

  // Unknown type
  return { type: TemplateType.UNKNOWN, confidence: 'low', detectedFormat }
}

/**
 * Check if template type matches expected type for a panel
 * @param {string} content - Raw configuration content
 * @param {string} expectedType - Expected template type (from TemplateType)
 * @param {string} [format] - Optional format hint
 * @returns {{matches: boolean, detectedType: string, detectedTypeName: string, expectedTypeName: string, suggestedPanel: string|null}}
 */
export function validateTemplateType(content, expectedType, format = null) {
  const detection = detectTemplateType(content, format)

  return {
    matches: detection.type === expectedType || detection.type === TemplateType.UNKNOWN,
    detectedType: detection.type,
    detectedTypeName: TemplateTypeNames[detection.type],
    expectedTypeName: TemplateTypeNames[expectedType],
    suggestedPanel: TemplateTypePanels[detection.type],
    confidence: detection.confidence
  }
}
