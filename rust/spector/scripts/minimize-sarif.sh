#!/bin/sh
# Reduces a CodeQL SARIF log to what the adapter reads, for a checked-in test fixture:
# results with their first code flow, rule metadata and the two extraction statistics.
# Absolute paths, snippets and run metadata are dropped.
#
#   minimize-sarif.sh full.sarif > tests/fixtures/sarif/<app>.sarif
set -eu
jq '{version, runs: [.runs[0] | {
  tool: {driver: {name: .tool.driver.name, semanticVersion: .tool.driver.semanticVersion,
    rules: [.tool.driver.rules[] | {id, properties: {name: .properties.name, tags: .properties.tags,
      precision: .properties.precision, "security-severity": .properties["security-severity"]}}]}},
  properties: {metricResults: [.properties.metricResults[]
    | select(.message.text == "Files extracted - with errors" or .message.text == "Extraction errors")
    | {value, message}]},
  results: [.results[] | {ruleId, message,
    locations: [.locations[0] | {physicalLocation: {
      artifactLocation: {uri: .physicalLocation.artifactLocation.uri, uriBaseId: .physicalLocation.artifactLocation.uriBaseId},
      region: .physicalLocation.region}}],
    codeFlows: ((.codeFlows // [])[0:1] | map({threadFlows: [.threadFlows[] | {locations: [.locations[] | {location: {
      physicalLocation: {
        artifactLocation: {uri: .location.physicalLocation.artifactLocation.uri, uriBaseId: .location.physicalLocation.artifactLocation.uriBaseId},
        region: .location.physicalLocation.region},
      message: .location.message}}]}]}))}]}]}' "$1"
